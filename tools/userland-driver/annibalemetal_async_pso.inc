/*
 * Bounded asynchronous pipeline compilation pool.
 *
 * _MTLDevice's default async completionHandler: entry points hand requests to a nil compiler and
 * never invoke the completion block. Running compilation synchronously on the caller thread stalls
 * engines that batch thousands of async PSOs at startup, while dispatching onto 512 KiB GCD worker
 * threads overflows the stack during deep LLVM/NIR translation.
 *
 * A lazily started pool of up to 4 detached pthreads, each configured with an 8 MiB stack, compiles
 * descriptor snapshots concurrently and invokes each completionHandler outside internal locks.
 */
#include <Block.h>
#include <limits.h>
#include <pthread.h>
#include <pthread/qos.h>
#include <stdlib.h>

#define RW_ASYNC_PSO_STACK_BYTES     (8u * 1024u * 1024u)
#define RW_ASYNC_PSO_DEFAULT_WORKERS 4u
#define RW_ASYNC_PSO_MAX_WORKERS     4u
#define RW_ASYNC_PSO_QUEUE_CAP       256u

@interface AnnibaleMetalDevice (AnnibaleAsyncPSOSyncForward)
- (id)newRenderPipelineStateWithDescriptor:(MTLRenderPipelineDescriptor *)descriptor
				     error:(NSError **)error;
- (id)newRenderPipelineStateWithDescriptor:(id)descriptor
				   options:(NSUInteger)options
				reflection:(id *)reflection
				     error:(NSError **)error;
- (id)newComputePipelineStateWithFunction:(id)function
				    error:(NSError **)error;
- (id)newComputePipelineStateWithDescriptor:(id)descriptor
				    options:(NSUInteger)options
				 reflection:(id *)reflection
				      error:(NSError **)error;
@end

typedef void (^rw_async_pso_cb2_t)(id, NSError *);
typedef void (^rw_async_pso_cb3_t)(id, id, NSError *);

enum rw_async_pso_kind {
	RW_ASYNC_PSO_RENDER = 0,
	RW_ASYNC_PSO_RENDER_OPT = 1,
	RW_ASYNC_PSO_COMPUTE_FN = 2,
	RW_ASYNC_PSO_COMPUTE_OPT = 3,
};

struct rw_async_pso_job {
	enum rw_async_pso_kind kind;
	AnnibaleMetalDevice *device;
	id payload;
	NSUInteger options;
	rw_async_pso_cb2_t cb2;
	rw_async_pso_cb3_t cb3;
	struct rw_async_pso_job *next;
};

static struct {
	pthread_mutex_t lock;
	pthread_cond_t not_empty;
	pthread_cond_t not_full;
	struct rw_async_pso_job *head;
	struct rw_async_pso_job *tail;
	unsigned queued;
	unsigned live_workers;
} rw_async_pso_pool = {
	.lock = PTHREAD_MUTEX_INITIALIZER,
	.not_empty = PTHREAD_COND_INITIALIZER,
	.not_full = PTHREAD_COND_INITIALIZER,
};

static pthread_once_t rw_async_pso_once = PTHREAD_ONCE_INIT;
static _Thread_local bool rw_async_pso_on_worker;

static id
rw_async_pso_snapshot_descriptor(id descriptor)
{
	if (descriptor == nil) {
		return nil;
	}
	if ([descriptor respondsToSelector:@selector(copyWithZone:)]) {
		return [descriptor copy];
	}
	return [descriptor retain];
}

static void
rw_async_pso_execute(struct rw_async_pso_job *job)
{
	NSError *error = nil;
	id reflection = nil;
	id state = nil;

	switch (job->kind) {
	case RW_ASYNC_PSO_RENDER:
		state = [job->device newRenderPipelineStateWithDescriptor:job->payload
								    error:&error];
		if (job->cb2 != NULL) {
			job->cb2(state, error);
		}
		break;
	case RW_ASYNC_PSO_RENDER_OPT:
		state = [job->device newRenderPipelineStateWithDescriptor:job->payload
								  options:job->options
							       reflection:&reflection
								    error:&error];
		if (job->cb3 != NULL) {
			job->cb3(state, reflection, error);
		}
		break;
	case RW_ASYNC_PSO_COMPUTE_FN:
		state = [job->device newComputePipelineStateWithFunction:job->payload
								   error:&error];
		if (job->cb2 != NULL) {
			job->cb2(state, error);
		}
		break;
	case RW_ASYNC_PSO_COMPUTE_OPT:
		state = [job->device newComputePipelineStateWithDescriptor:job->payload
								   options:job->options
								reflection:&reflection
								     error:&error];
		if (job->cb3 != NULL) {
			job->cb3(state, reflection, error);
		}
		break;
	}
	[state release];
	[job->payload release];
	if (job->cb2 != NULL) {
		Block_release(job->cb2);
	}
	if (job->cb3 != NULL) {
		Block_release(job->cb3);
	}
}

static void *
rw_async_pso_worker_main(void *arg)
{
	char tname[32];

	snprintf(tname, sizeof(tname), "annibale.async-pso.%u", (unsigned)(uintptr_t)arg);
	pthread_setname_np(tname);
	rw_async_pso_on_worker = true;

	for (;;) {
		struct rw_async_pso_job *job;

		pthread_mutex_lock(&rw_async_pso_pool.lock);
		while (rw_async_pso_pool.head == NULL) {
			pthread_cond_wait(&rw_async_pso_pool.not_empty, &rw_async_pso_pool.lock);
		}
		job = rw_async_pso_pool.head;
		rw_async_pso_pool.head = job->next;
		if (rw_async_pso_pool.head == NULL) {
			rw_async_pso_pool.tail = NULL;
		}
		job->next = NULL;
		rw_async_pso_pool.queued--;
		if (rw_async_pso_pool.queued < RW_ASYNC_PSO_QUEUE_CAP) {
			pthread_cond_signal(&rw_async_pso_pool.not_full);
		}
		pthread_mutex_unlock(&rw_async_pso_pool.lock);

		AnnibaleMetalDevice *dev = job->device;
		@autoreleasepool {
			rw_async_pso_execute(job);
		}
		[dev release];
		free(job);
	}
	return NULL;
}

static void
rw_async_pso_init_once(void)
{
	unsigned target = RW_ASYNC_PSO_DEFAULT_WORKERS;
	const char *env = getenv("ANNIBALE_ASYNC_PSO_THREADS");
	pthread_attr_t attr;
	size_t stack_bytes = RW_ASYNC_PSO_STACK_BYTES;

	if (env != NULL && env[0] != '\0') {
		char *end = NULL;
		unsigned long parsed = strtoul(env, &end, 10);
		if (end != env) {
			target = parsed > RW_ASYNC_PSO_MAX_WORKERS
			    ? RW_ASYNC_PSO_MAX_WORKERS : (unsigned)parsed;
		}
	}
	if (target == 0 || pthread_attr_init(&attr) != 0) {
		return;
	}
	if (stack_bytes < (size_t)PTHREAD_STACK_MIN) {
		stack_bytes = (size_t)PTHREAD_STACK_MIN;
	}
	(void)pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	(void)pthread_attr_set_qos_class_np(&attr, QOS_CLASS_USER_INITIATED, 0);
	if (pthread_attr_setstacksize(&attr, stack_bytes) == 0) {
		for (unsigned i = 0; i < target; i++) {
			pthread_t tid;
			if (pthread_create(&tid, &attr, rw_async_pso_worker_main,
					   (void *)(uintptr_t)i) == 0) {
				rw_async_pso_pool.live_workers++;
			}
		}
	}
	pthread_attr_destroy(&attr);
}

static void
rw_async_pso_enqueue(enum rw_async_pso_kind kind, AnnibaleMetalDevice *device, id payload,
		     NSUInteger options, rw_async_pso_cb2_t cb2, rw_async_pso_cb3_t cb3)
{
	struct rw_async_pso_job *job = calloc(1, sizeof(*job));
	struct rw_async_pso_job fallback;
	struct rw_async_pso_job *use = job != NULL ? job : &fallback;

	if (job == NULL) {
		memset(&fallback, 0, sizeof(fallback));
	}
	use->kind = kind;
	use->device = [device retain];
	use->payload = payload;
	use->options = options;
	use->cb2 = cb2 != NULL ? Block_copy(cb2) : NULL;
	use->cb3 = cb3 != NULL ? Block_copy(cb3) : NULL;

	pthread_once(&rw_async_pso_once, rw_async_pso_init_once);
	if (job == NULL || rw_async_pso_pool.live_workers == 0) {
		AnnibaleMetalDevice *dev = use->device;
		@autoreleasepool {
			rw_async_pso_execute(use);
		}
		[dev release];
		free(job);
		return;
	}

	pthread_mutex_lock(&rw_async_pso_pool.lock);
	while (!rw_async_pso_on_worker &&
	       rw_async_pso_pool.queued >= RW_ASYNC_PSO_QUEUE_CAP) {
		pthread_cond_wait(&rw_async_pso_pool.not_full, &rw_async_pso_pool.lock);
	}
	job->next = NULL;
	if (rw_async_pso_pool.tail != NULL) {
		rw_async_pso_pool.tail->next = job;
	} else {
		rw_async_pso_pool.head = job;
	}
	rw_async_pso_pool.tail = job;
	rw_async_pso_pool.queued++;
	pthread_cond_signal(&rw_async_pso_pool.not_empty);
	pthread_mutex_unlock(&rw_async_pso_pool.lock);
}

static void
rw_async_pso_submit_render(AnnibaleMetalDevice *device, id descriptor, rw_async_pso_cb2_t handler)
{
	rw_async_pso_enqueue(RW_ASYNC_PSO_RENDER, device,
			     rw_async_pso_snapshot_descriptor(descriptor), 0, handler, NULL);
}

static void
rw_async_pso_submit_render_options(AnnibaleMetalDevice *device, id descriptor, NSUInteger options,
				   rw_async_pso_cb3_t handler)
{
	rw_async_pso_enqueue(RW_ASYNC_PSO_RENDER_OPT, device,
			     rw_async_pso_snapshot_descriptor(descriptor), options, NULL, handler);
}

static void
rw_async_pso_submit_compute_function(AnnibaleMetalDevice *device, id function,
				     rw_async_pso_cb2_t handler)
{
	rw_async_pso_enqueue(RW_ASYNC_PSO_COMPUTE_FN, device, [function retain], 0, handler, NULL);
}

static void
rw_async_pso_submit_compute_options(AnnibaleMetalDevice *device, id descriptor, NSUInteger options,
				    rw_async_pso_cb3_t handler)
{
	rw_async_pso_enqueue(RW_ASYNC_PSO_COMPUTE_OPT, device,
			     rw_async_pso_snapshot_descriptor(descriptor), options, NULL, handler);
}
