#!/usr/bin/env python3
"""Host ASan+UBSan and TSan concurrency tests for the bounded 8 MiB-stack async PSO thread pool:
1. Verifies worker stack >= 8 MiB via pthread_get_stacksize_np and touches a 4 MiB stack frame.
2. Submits 320 concurrent render + compute async PSOs across 4 threads while mutating the caller's
   MTLRenderPipelineDescriptor / MTLComputePipelineDescriptor immediately after submission return.
3. Exercises >256 queue cap backpressure and re-entrant submission from inside completionHandler.
4. Verifies ANNIBALE_ASYNC_PSO_THREADS=0 synchronous fallback and negative mutant catch on missing copy.
"""
from pathlib import Path
import os
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / "tools/userland-driver"
AIR_HDR = ROOT.parent / "hackios-xnu-userland/tools/mesa/air"


def extract(path: Path, marker: str) -> str:
    text = path.read_text()
    start = text.index(marker)
    opening = text.index("{", start)
    depth = 0
    for tok in re.finditer(
        r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]',
        text[opening:],
        re.S,
    ):
        if tok.group() == "{":
            depth += 1
        elif tok.group() == "}":
            depth -= 1
            if depth == 0:
                return text[start : opening + tok.end()]
    raise RuntimeError(f"unmatched braces for {marker}")


PREFIX = r'''
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <CommonCrypto/CommonDigest.h>
#include <assert.h>
#include <mach/mach_time.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "air_metal.h"
#include "air_metal_reflection.h"

#define RW_LINKED_MAX 16
static FILE *rw_console = NULL;
static bool rw_log_verbose = true;
'''

STUBS_BEFORE_PIPECACHE = r'''
static void air_fail_dump(const void *b, NSUInteger l, const char *s, const char *n) {
    air_dump(b, l, s, n, true);
}

struct rwa_device { int id; };
struct rwa_render {
    unsigned color0_fmt;
    unsigned depth_fmt;
    unsigned vattr0_fmt;
    unsigned vlayout0_stride;
    unsigned blend0;
    uint32_t vert_tag, frag_tag;
};
struct rwa_compute {
    uint32_t fn_tag;
};

static unsigned g_worker_stack_ok;
static unsigned g_deep_stack_runs;
static unsigned g_render_creates, g_render_destroys;
static unsigned g_compute_creates, g_compute_destroys;

/* Touch a real 4 MiB stack allocation across 16 x 256 KiB recursive frames; crashes 512 KiB stacks. */
__attribute__((noinline))
static uint32_t touch_deep_stack(unsigned depth, uint32_t seed) {
    volatile uint8_t frame[256 * 1024];
    frame[0] = (uint8_t)(seed + depth);
    frame[sizeof(frame) - 1] = (uint8_t)(seed ^ depth);
    if (depth > 1) {
        return touch_deep_stack(depth - 1, seed + frame[0]) + frame[sizeof(frame) - 1];
    }
    return frame[0] + frame[sizeof(frame) - 1];
}

static void verify_worker_stack_once_per_call(uint32_t seed) {
    if (getenv("ANNIBALE_ASYNC_PSO_THREADS") != NULL &&
        strcmp(getenv("ANNIBALE_ASYNC_PSO_THREADS"), "0") == 0) {
        return;
    }
    size_t sz = pthread_get_stacksize_np(pthread_self());
    if (sz >= (8u * 1024u * 1024u)) {
        __atomic_add_fetch(&g_worker_stack_ok, 1u, __ATOMIC_RELAXED);
    }
    uint32_t acc = touch_deep_stack(16, seed);
    if (acc != 0xffffffffu) {
        __atomic_add_fetch(&g_deep_stack_runs, 1u, __ATOMIC_RELAXED);
    }
}

static struct rwa_render *mock_render_create_linked(
    struct rwa_device *dev, const void *va, size_t vl, const char *vn,
    const void *fa, size_t fl, const char *fn,
    const struct rwa_linked_function *lf, unsigned nlf,
    const struct rwa_render_shape *shape, struct rwa_render_info *info,
    char *why, size_t why_size) {
    (void)dev; (void)vn; (void)fn; (void)lf; (void)nlf;
    verify_worker_stack_once_per_call((uint32_t)vl);
    /* Pause 1.2 ms so the caller thread has already mutated its descriptor dozens of times. */
    usleep(1200);
    uint32_t vtag = 0, ftag = 0;
    if (va && vl >= 4) memcpy(&vtag, va, 4);
    if (fa && fl >= 4) memcpy(&ftag, fa, 4);
    if (ftag == 0xdeadbeefu) {
        snprintf(why, why_size, "intentional test refusal");
        return NULL;
    }
    struct rwa_render *r = calloc(1, sizeof(*r));
    r->color0_fmt = shape->color_format[0];
    r->depth_fmt = shape->depth_format;
    r->vattr0_fmt = shape->vertex_attribute[0].format;
    r->vlayout0_stride = shape->vertex_layout[0].stride;
    r->blend0 = shape->color_blend[0].blending_enabled;
    r->vert_tag = vtag;
    r->frag_tag = ftag;
    info->blend_enabled_mask = r->blend0;
    info->color_write_masks = 0xfu;
    __atomic_add_fetch(&g_render_creates, 1u, __ATOMIC_RELAXED);
    return r;
}

static void mock_render_destroy(struct rwa_render *r) {
    if (r) {
        __atomic_add_fetch(&g_render_destroys, 1u, __ATOMIC_RELAXED);
        free(r);
    }
}

static int mock_render_reflection(const struct rwa_render *r,
                                  struct rwa_render_reflection *out,
                                  char *why, size_t why_size) {
    (void)r; (void)why; (void)why_size;
    memset(out, 0, sizeof(*out));
    return 0;
}

static struct rwa_compute *mock_compute_create_deferred(
    struct rwa_device *dev, const void *air, size_t len, const char *name,
    struct rwa_compute_info *info, char *why, size_t why_size) {
    (void)dev; (void)name;
    verify_worker_stack_once_per_call((uint32_t)len);
    usleep(900);
    uint32_t tag = 0;
    if (air && len >= 4) memcpy(&tag, air, 4);
    if (tag == 0xbad00badu) {
        snprintf(why, why_size, "intentional compute refusal");
        return NULL;
    }
    struct rwa_compute *c = calloc(1, sizeof(*c));
    c->fn_tag = tag;
    info->max_threads_per_group = 512;
    info->thread_execution_width = 64;
    __atomic_add_fetch(&g_compute_creates, 1u, __ATOMIC_RELAXED);
    return c;
}

static void mock_compute_destroy(struct rwa_compute *c) {
    if (c) {
        __atomic_add_fetch(&g_compute_destroys, 1u, __ATOMIC_RELAXED);
        free(c);
    }
}

static int mock_compute_reflection(const struct rwa_compute *c,
                                   const struct rwa_compute_reflection **out,
                                   char *why, size_t why_size) {
    (void)c; (void)why; (void)why_size;
    static const struct rwa_compute_reflection empty = { 0 };
    *out = &empty;
    return 0;
}

static struct {
    struct rwa_render *(*render_create)(struct rwa_device *, const void *, size_t, const char *,
        const void *, size_t, const char *, const struct rwa_render_shape *,
        struct rwa_render_info *, char *, size_t);
    struct rwa_render *(*render_create_linked)(struct rwa_device *, const void *, size_t,
        const char *, const void *, size_t, const char *, const struct rwa_linked_function *,
        unsigned, const struct rwa_render_shape *, struct rwa_render_info *, char *, size_t);
    void (*render_destroy)(struct rwa_render *);
    int (*render_get_reflection)(const struct rwa_render *, struct rwa_render_reflection *,
        char *, size_t);
    struct rwa_compute *(*compute_create)(struct rwa_device *, const void *, size_t,
        const char *, struct rwa_compute_info *, char *, size_t);
    struct rwa_compute *(*compute_create_deferred)(struct rwa_device *, const void *, size_t,
        const char *, struct rwa_compute_info *, char *, size_t);
    struct rwa_compute *(*compute_create_stitched)(struct rwa_device *,
        const struct rwa_stitched_kernel *, struct rwa_compute_info *, char *, size_t);
    void (*compute_destroy)(struct rwa_compute *);
    int (*compute_get_reflection)(const struct rwa_compute *,
        const struct rwa_compute_reflection **, char *, size_t);
} mesa = {
    .render_create = (void *)1,
    .render_create_linked = mock_render_create_linked,
    .render_destroy = mock_render_destroy,
    .render_get_reflection = mock_render_reflection,
    .compute_create = mock_compute_create_deferred,
    .compute_create_deferred = mock_compute_create_deferred,
    .compute_destroy = mock_compute_destroy,
    .compute_get_reflection = mock_compute_reflection,
};
'''

STUBS_AFTER_PIPECACHE = r'''
static unsigned ann_canonical_pixel_format(unsigned fmt) { return fmt; }
static void rw_stitch_dump_linked(id d) { (void)d; }
static void rw_dump_pipeline_air(id d) { (void)d; }
static void rw_dump_linked(id d) { (void)d; }
static NSData *rw_glvm_air(NSData *air, char *w, size_t ws) { (void)w; (void)ws; return air; }
static unsigned rw_linked_fragment_functions(id d, struct rwa_linked_function *o, unsigned m, NSMutableData *s) {
    (void)d; (void)o; (void)m; (void)s; return 0;
}
static void rw_linked_free(NSMutableData *s) { (void)s; }
static BOOL rw_stitched_nodes(id f, struct rwa_linked_function *g, NSMutableData *s, struct rwa_stitched_kernel *k) {
    (void)f; (void)g; (void)s; (void)k; return NO;
}
static void rw_fg_compile_enter(void) {}
static void rw_fg_compile_leave(void) {}
static void rw_harvest_touch(const unsigned char k[CC_SHA256_DIGEST_LENGTH]) { (void)k; }
static void rw_harvest_record(const unsigned char k[CC_SHA256_DIGEST_LENGTH],
    const void *va, size_t vl, const char *vn, const void *fa, size_t fl, const char *fn,
    const struct rwa_render_shape *sh, const struct rwa_linked_function *lf, unsigned nlf) {
    (void)k; (void)va; (void)vl; (void)vn; (void)fa; (void)fl; (void)fn; (void)sh; (void)lf; (void)nlf;
}
static void rw_keep_air(const void *r, NSData *v, const char *vn, NSData *f, const char *fn, const char *l) {
    (void)r; (void)v; (void)vn; (void)f; (void)fn; (void)l;
}
static id rw_render_reflection(const struct rwa_render_reflection *m, NSString **why) {
    (void)m; (void)why;
    return [[NSObject alloc] init];
}
static id rw_compute_reflection(const struct rwa_compute_reflection *m, NSString **why) {
    (void)m; (void)why;
    return [[NSObject alloc] init];
}
static BOOL rw_descriptor_bool(id object, const char *name, BOOL fallback) {
    SEL sel = sel_getUid(name);
    return [object respondsToSelector:sel] ? ((BOOL (*)(id, SEL))objc_msgSend)(object, sel) : fallback;
}
static NSUInteger rw_descriptor_integer(id object, const char *name, NSUInteger fallback) {
    SEL sel = sel_getUid(name);
    return [object respondsToSelector:sel] ? ((NSUInteger (*)(id, SEL))objc_msgSend)(object, sel) : fallback;
}

@interface NSObject (AnnibaleStitchTestDecls)
- (id)annibaleUnspecializedFunction;
- (id)annibaleGraph;
@end

@interface MockAIRFunction : NSObject {
    NSString *_name;
    NSData *_bitcode;
}
- (instancetype)initWithName:(NSString *)name tag:(uint32_t)tag;
- (NSString *)name;
- (NSData *)bitcodeData;
- (MTLFunctionType)functionType;
- (id)device;
@end

@implementation MockAIRFunction
- (instancetype)initWithName:(NSString *)name tag:(uint32_t)tag {
    self = [super init];
    if (self) {
        _name = [name copy];
        uint32_t words[4] = { 0x0b17c0deu, tag, tag ^ 0x5a5a5a5au, 0x12345678u };
        /* Note first dword != 3 so rw_glvm_air leaves real AIR bytes untouched. */
        memcpy(&words[0], &tag, 4);
        if (words[0] == 3) words[0] = 0x33000003u;
        _bitcode = [[NSData alloc] initWithBytes:words length:sizeof(words)];
    }
    return self;
}
- (NSString *)name { return _name; }
- (NSData *)bitcodeData { return _bitcode; }
- (MTLFunctionType)functionType { return MTLFunctionTypeVertex; }
- (id)device { return nil; }
- (void)dealloc {
    [_name release];
    [_bitcode release];
    [super dealloc];
}
@end

@class AnnibaleMetalDevice;

@interface AnnibaleMetalRenderPipeline : NSObject {
@public
    AnnibaleMetalDevice *_owner;
    struct rwa_render *_render;
    NSString *_labelSnap;
}
- (instancetype)initWithAnnibaleDevice:(AnnibaleMetalDevice *)dev
                                render:(struct rwa_render *)r
                                  info:(const struct rwa_render_info *)info
                            descriptor:(id)desc;
- (struct rwa_render *)render;
- (NSString *)labelSnap;
@end

@implementation AnnibaleMetalRenderPipeline
- (instancetype)initWithAnnibaleDevice:(AnnibaleMetalDevice *)dev
                                render:(struct rwa_render *)r
                                  info:(const struct rwa_render_info *)info
                            descriptor:(id)desc {
    (void)info;
    self = [super init];
    if (self) {
        _owner = [dev retain];
        _render = r;
        _labelSnap = [[desc label] copy];
    }
    return self;
}
- (struct rwa_render *)render { return _render; }
- (NSString *)labelSnap { return _labelSnap; }
- (void)dealloc {
    if (_render) rw_pipe_release(_render);
    [_labelSnap release];
    [_owner release];
    [super dealloc];
}
@end

@interface AnnibaleMetalComputePipeline : NSObject {
@public
    AnnibaleMetalDevice *_owner;
    struct rwa_compute *_compute;
    NSString *_labelSnap;
}
- (instancetype)initWithAnnibaleDevice:(AnnibaleMetalDevice *)dev
                               compute:(struct rwa_compute *)c
                                  info:(const struct rwa_compute_info *)info
                            descriptor:(id)desc;
- (struct rwa_compute *)compute;
- (NSString *)labelSnap;
@end

@implementation AnnibaleMetalComputePipeline
- (instancetype)initWithAnnibaleDevice:(AnnibaleMetalDevice *)dev
                               compute:(struct rwa_compute *)c
                                  info:(const struct rwa_compute_info *)info
                            descriptor:(id)desc {
    (void)info;
    self = [super init];
    if (self) {
        _owner = [dev retain];
        _compute = c;
        _labelSnap = [desc respondsToSelector:@selector(label)] ? [[desc label] copy] : nil;
    }
    return self;
}
- (struct rwa_compute *)compute { return _compute; }
- (NSString *)labelSnap { return _labelSnap; }
- (void)dealloc {
    if (_compute) rw_compute_pipe_release(_compute);
    [_labelSnap release];
    [_owner release];
    [super dealloc];
}
@end

@interface AnnibaleMetalDevice : NSObject {
@public
    struct rwa_device *_mesa;
}
- (id)fail:(NSError **)error with:(NSString *)reason;
- (id)pipelineForFunction:(id)function descriptor:(id)descriptor error:(NSError **)error;
@end
'''

MAIN = r'''
@end

struct caller_ctx {
    AnnibaleMetalDevice *dev;
    unsigned tid;
    dispatch_group_t grp;
};

static unsigned g_cb_total, g_cb_mismatches, g_reentrant_done;

static void *caller_thread_fn(void *arg) {
    struct caller_ctx *ctx = (struct caller_ctx *)arg;
    @autoreleasepool {
        /* Single mutable descriptor objects per thread, mutated right after each async call returns. */
        MTLRenderPipelineDescriptor *rd = [[MTLRenderPipelineDescriptor alloc] init];
        MTLComputePipelineDescriptor *cd = [[MTLComputePipelineDescriptor alloc] init];
        MockAIRFunction *poison_v = [[MockAIRFunction alloc] initWithName:@"poison_v" tag:0x99990001u];
        MockAIRFunction *poison_f = [[MockAIRFunction alloc] initWithName:@"poison_f" tag:0x99990002u];
        MockAIRFunction *poison_c = [[MockAIRFunction alloc] initWithName:@"poison_c" tag:0x99990003u];

        const unsigned formats[4] = {
            MTLPixelFormatBGRA8Unorm,
            MTLPixelFormatRGBA8Unorm,
            MTLPixelFormatRGBA16Float,
            MTLPixelFormatBGR10A2Unorm,
        };

        for (unsigned i = 0; i < 40; i++) {
            uint32_t vtag = 0x10000u + ctx->tid * 256u + i * 2u + 1u;
            uint32_t ftag = (i == 39) ? 0xdeadbeefu : (0x20000u + ctx->tid * 256u + i * 2u + 1u);
            unsigned cfmt = formats[(ctx->tid + i) & 3u];
            unsigned dfmt = (i & 1u) ? MTLPixelFormatDepth32Float : MTLPixelFormatInvalid;
            unsigned vfmt = (unsigned)MTLVertexFormatFloat4;
            unsigned stride = 16u + (i % 8u) * 4u;
            BOOL blend = (i & 1u) != 0;
            NSString *want_label = [NSString stringWithFormat:@"r-%u-%u", ctx->tid, i];

            MockAIRFunction *vf = [[MockAIRFunction alloc] initWithName:want_label tag:vtag];
            MockAIRFunction *ff = [[MockAIRFunction alloc] initWithName:want_label tag:ftag];
            rd.label = want_label;
            rd.vertexFunction = (id<MTLFunction>)vf;
            rd.fragmentFunction = (id<MTLFunction>)ff;
            rd.colorAttachments[0].pixelFormat = cfmt;
            rd.colorAttachments[0].blendingEnabled = blend;
            rd.depthAttachmentPixelFormat = dfmt;
            rd.vertexDescriptor.attributes[0].format = vfmt;
            rd.vertexDescriptor.layouts[0].stride = stride;

            dispatch_group_enter(ctx->grp);
            if ((i & 1u) == 0) {
                [ctx->dev newRenderPipelineStateWithDescriptor:rd
                                             completionHandler:^(id state, NSError *err) {
                    __atomic_add_fetch(&g_cb_total, 1u, __ATOMIC_RELAXED);
                    bool ok;
                    if (ftag == 0xdeadbeefu) {
                        ok = (state == nil && err != nil);
                    } else {
                        AnnibaleMetalRenderPipeline *p = state;
                        struct rwa_render *r = [p render];
                        ok = (p != nil && err == nil && r != NULL &&
                              [[p labelSnap] isEqualToString:want_label] &&
                              r->vert_tag == vtag && r->frag_tag == ftag &&
                              r->color0_fmt == cfmt && r->depth_fmt == dfmt &&
                              r->vattr0_fmt == vfmt && r->vlayout0_stride == stride &&
                              r->blend0 == (blend ? 1u : 0u));
                    }
                    if (!ok) __atomic_add_fetch(&g_cb_mismatches, 1u, __ATOMIC_RELAXED);
                    dispatch_group_leave(ctx->grp);
                }];
            } else {
                NSUInteger opts = MTLPipelineOptionBindingInfo | MTLPipelineOptionBufferTypeInfo;
                [ctx->dev newRenderPipelineStateWithDescriptor:rd options:opts
                                             completionHandler:^(id state, id refl, NSError *err) {
                    __atomic_add_fetch(&g_cb_total, 1u, __ATOMIC_RELAXED);
                    bool ok;
                    if (ftag == 0xdeadbeefu) {
                        ok = (state == nil && refl == nil && err != nil);
                    } else {
                        AnnibaleMetalRenderPipeline *p = state;
                        struct rwa_render *r = [p render];
                        ok = (p != nil && refl != nil && err == nil && r != NULL &&
                              [[p labelSnap] isEqualToString:want_label] &&
                              r->vert_tag == vtag && r->frag_tag == ftag &&
                              r->color0_fmt == cfmt && r->depth_fmt == dfmt &&
                              r->vattr0_fmt == vfmt && r->vlayout0_stride == stride &&
                              r->blend0 == (blend ? 1u : 0u));
                    }
                    if (!ok) __atomic_add_fetch(&g_cb_mismatches, 1u, __ATOMIC_RELAXED);
                    dispatch_group_leave(ctx->grp);
                }];
            }
            /* Immediately poison every field on rd before worker finishes sleeping. */
            rd.label = @"POISON_LABEL";
            rd.vertexFunction = (id<MTLFunction>)poison_v;
            rd.fragmentFunction = (id<MTLFunction>)poison_f;
            rd.colorAttachments[0].pixelFormat = MTLPixelFormatR8Unorm;
            rd.colorAttachments[0].blendingEnabled = !blend;
            rd.depthAttachmentPixelFormat = MTLPixelFormatDepth16Unorm;
            rd.vertexDescriptor.attributes[0].format = MTLVertexFormatUChar2;
            rd.vertexDescriptor.layouts[0].stride = 999;
            [vf release];
            [ff release];

            /* Compute async PSOs (alternating WithFunction: and WithDescriptor:options:). */
            uint32_t ctag = (i == 39) ? 0xbad00badu : (0x40000u + ctx->tid * 256u + i * 2u + 1u);
            NSString *c_label = [NSString stringWithFormat:@"c-%u-%u", ctx->tid, i];
            MockAIRFunction *cf = [[MockAIRFunction alloc] initWithName:c_label tag:ctag];
            dispatch_group_enter(ctx->grp);
            if ((i & 1u) == 0) {
                [ctx->dev newComputePipelineStateWithFunction:cf
                                            completionHandler:^(id state, NSError *err) {
                    __atomic_add_fetch(&g_cb_total, 1u, __ATOMIC_RELAXED);
                    bool ok = (ctag == 0xbad00badu)
                        ? (state == nil && err != nil)
                        : (state != nil && err == nil &&
                           [(AnnibaleMetalComputePipeline *)state compute]->fn_tag == ctag);
                    if (!ok) __atomic_add_fetch(&g_cb_mismatches, 1u, __ATOMIC_RELAXED);
                    dispatch_group_leave(ctx->grp);
                }];
            } else {
                cd.label = c_label;
                cd.computeFunction = (id<MTLFunction>)cf;
                NSUInteger opts = MTLPipelineOptionBindingInfo;
                [ctx->dev newComputePipelineStateWithDescriptor:cd options:opts
                                              completionHandler:^(id state, id refl, NSError *err) {
                    __atomic_add_fetch(&g_cb_total, 1u, __ATOMIC_RELAXED);
                    bool ok;
                    if (ctag == 0xbad00badu) {
                        ok = (state == nil && refl == nil && err != nil);
                    } else {
                        AnnibaleMetalComputePipeline *cp = state;
                        ok = (cp != nil && refl != nil && err == nil &&
                              [[cp labelSnap] isEqualToString:c_label] &&
                              [cp compute]->fn_tag == ctag);
                    }
                    if (!ok) __atomic_add_fetch(&g_cb_mismatches, 1u, __ATOMIC_RELAXED);
                    dispatch_group_leave(ctx->grp);
                }];
                cd.label = @"POISON_COMPUTE";
                cd.computeFunction = (id<MTLFunction>)poison_c;
            }
            [cf release];
        }

        [poison_v release];
        [poison_f release];
        [poison_c release];
        [rd release];
        [cd release];
    }
    return NULL;
}

int main(void) {
    @autoreleasepool {
        /* Redirect rw_print verbose output to a sink FILE* so verbose blend/pipeline logs run under TSan without flooding stdout. */
        rw_console = fopen("/dev/null", "w");
        assert(rw_console != NULL);

        struct rwa_device mesa_dev = { .id = 1 };
        AnnibaleMetalDevice *dev = [[AnnibaleMetalDevice alloc] init];
        dev->_mesa = &mesa_dev;

        dispatch_group_t grp = dispatch_group_create();
        pthread_t callers[4];
        struct caller_ctx ctxs[4];
        for (unsigned t = 0; t < 4; t++) {
            ctxs[t] = (struct caller_ctx){ .dev = dev, .tid = t, .grp = grp };
            assert(pthread_create(&callers[t], NULL, caller_thread_fn, &ctxs[t]) == 0);
        }
        for (unsigned t = 0; t < 4; t++) {
            pthread_join(callers[t], NULL);
        }
        long waited = dispatch_group_wait(grp, dispatch_time(DISPATCH_TIME_NOW, 30LL * NSEC_PER_SEC));
        assert(waited == 0);

        /* Re-entrant burst > RW_ASYNC_PSO_QUEUE_CAP (300 parents each spawning 1 child inside completionHandler). */
        g_reentrant_done = 0;
        MockAIRFunction *rf = [[MockAIRFunction alloc] initWithName:@"reentrant_fn" tag:0x77770001u];
        for (unsigned k = 0; k < 300; k++) {
            dispatch_group_enter(grp);
            [dev newComputePipelineStateWithFunction:rf completionHandler:^(id s1, NSError *e1) {
                if (s1 != nil && e1 == nil) {
                    dispatch_group_enter(grp);
                    [dev newComputePipelineStateWithFunction:rf completionHandler:^(id s2, NSError *e2) {
                        if (s2 != nil && e2 == nil) {
                            __atomic_add_fetch(&g_reentrant_done, 1u, __ATOMIC_RELAXED);
                        }
                        dispatch_group_leave(grp);
                    }];
                }
                dispatch_group_leave(grp);
            }];
        }
        [rf release];
        waited = dispatch_group_wait(grp, dispatch_time(DISPATCH_TIME_NOW, 30LL * NSEC_PER_SEC));
        assert(waited == 0);
        dispatch_release(grp);

        rw_pipe_forget(&mesa_dev);
        rw_compute_pipe_forget(&mesa_dev);
        [dev release];
        fclose(rw_console);
        rw_console = NULL;

        bool sync_mode = getenv("ANNIBALE_ASYNC_PSO_THREADS") != NULL &&
                         strcmp(getenv("ANNIBALE_ASYNC_PSO_THREADS"), "0") == 0;
        unsigned total = __atomic_load_n(&g_cb_total, __ATOMIC_ACQUIRE);
        unsigned mismatches = __atomic_load_n(&g_cb_mismatches, __ATOMIC_ACQUIRE);
        unsigned stack_ok = __atomic_load_n(&g_worker_stack_ok, __ATOMIC_ACQUIRE);
        unsigned deep_ok = __atomic_load_n(&g_deep_stack_runs, __ATOMIC_ACQUIRE);
        unsigned r_c = __atomic_load_n(&g_render_creates, __ATOMIC_ACQUIRE);
        unsigned r_d = __atomic_load_n(&g_render_destroys, __ATOMIC_ACQUIRE);
        unsigned c_c = __atomic_load_n(&g_compute_creates, __ATOMIC_ACQUIRE);
        unsigned c_d = __atomic_load_n(&g_compute_destroys, __ATOMIC_ACQUIRE);

        unsigned reent = __atomic_load_n(&g_reentrant_done, __ATOMIC_ACQUIRE);
        printf("async_pso: mode=%s callbacks=%u mismatches=%u reentrant=%u stack8m=%u deep4m=%u render=%u/%u compute=%u/%u\n",
               sync_mode ? "sync0" : "pool4", total, mismatches,
               reent, stack_ok, deep_ok, r_c, r_d, c_c, c_d);

        if (total != 320 || mismatches != 0 || reent != 300 ||
            r_c != r_d || c_c != c_d) {
            return 1;
        }
        if (!sync_mode && (stack_ok == 0 || stack_ok != deep_ok)) {
            return 2;
        }
        return 0;
    }
}
'''


def build_source(mutate_no_copy: bool = False) -> str:
    metal_m = DRIVER / "annibalemetal.m"
    diag_inc = DRIVER / "annibalemetal_diag.inc"
    pipecache_inc = DRIVER / "annibalemetal_pipecache.inc"
    async_inc = DRIVER / "annibalemetal_async_pso.inc"
    dev_inc = DRIVER / "annibalemetal_device.inc"
    caps_inc = DRIVER / "annibalemetal_device_caps.inc"

    metal_text = metal_m.read_text()
    rw_macros_start = metal_text.index("#define RW_ONCE(")
    rw_macros_end = metal_text.index("#define AIR_DUMP_MAX")

    async_text = async_inc.read_text()
    if mutate_no_copy:
        replaced = async_text.replace("return [descriptor copy];", "return [descriptor retain];", 1)
        assert replaced != async_text
        async_text = replaced

    return "\n".join([
        PREFIX,
        extract(metal_m, "static void\nrw_print("),
        metal_text[rw_macros_start:rw_macros_end],
        "#define AIR_DUMP_MAX 4\n#define AIR_DUMP_BYTES (16 * 1024)\n#define AIR_HUNG_BYTES (96 * 1024)",
        extract(metal_m, "static void\nair_dump("),
        STUBS_BEFORE_PIPECACHE,
        extract(diag_inc, "static bool\nrw_sync_draws("),
        extract(diag_inc, "static bool\nrw_one_sample("),
        "static pthread_mutex_t rw_blend_log_lock = PTHREAD_MUTEX_INITIALIZER;",
        extract(diag_inc, "static bool\nrw_blend_line("),
        extract(diag_inc, "static void\nrw_blend_result("),
        pipecache_inc.read_text(),
        STUBS_AFTER_PIPECACHE,
        async_text,
        "@implementation AnnibaleMetalDevice",
        extract(dev_inc, "- (id)newRenderPipelineStateWithDescriptor:(MTLRenderPipelineDescriptor *)descriptor\n\t\t\t\t     error:(NSError **)error"),
        extract(dev_inc, "- (id)newRenderPipelineStateWithDescriptor:(id)descriptor\n\t\t\t\t   options:(NSUInteger)options"),
        extract(dev_inc, "- (void)newRenderPipelineStateWithDescriptor:(id)descriptor\n\t\t\t   completionHandler:"),
        extract(dev_inc, "- (void)newRenderPipelineStateWithDescriptor:(id)descriptor\n\t\t\t\t     options:(NSUInteger)options\n\t\t\t   completionHandler:"),
        extract(caps_inc, "- (id)newComputePipelineStateWithDescriptor:(id)descriptor\n\t\t\t\t    options:(NSUInteger)options"),
        extract(caps_inc, "- (void)newComputePipelineStateWithFunction:(id)function\n\t\t\t  completionHandler:"),
        extract(caps_inc, "- (void)newComputePipelineStateWithDescriptor:(id)descriptor\n\t\t\t\t      options:(NSUInteger)options\n\t\t\t    completionHandler:"),
        extract(caps_inc, "- (id)newComputePipelineStateWithFunction:(id)function error:(NSError **)error"),
        extract(caps_inc, "- (id)pipelineForFunction:(id)function descriptor:(id)descriptor error:(NSError **)error"),
        extract(caps_inc, "- (id)fail:(NSError **)error with:(NSString *)reason"),
        MAIN,
    ])


def compile_and_run(tmp: Path, name: str, san: str, code: str, env_extra: dict | None = None,
                    expect_fail: bool = False) -> None:
    src = tmp / f"{name}.m"
    exe = tmp / name
    src.write_text(code)
    subprocess.run(
        [
            "xcrun", "-sdk", "macosx", "clang", "-fno-objc-arc", "-fblocks",
            "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-Wno-deprecated-declarations",
            f"-fsanitize={san}",
            "-I", str(DRIVER), "-I", str(AIR_HDR),
            "-framework", "Foundation", "-framework", "Metal",
            str(src), "-o", str(exe),
        ],
        check=True,
    )
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    res = subprocess.run([str(exe)], env=env, text=True, capture_output=True)
    if expect_fail:
        assert res.returncode != 0 or "ThreadSanitizer" in res.stderr, (
            f"mutant {name} unexpectedly passed: stdout={res.stdout} stderr={res.stderr}"
        )
        print(f"PASS mutant {name} caught (rc={res.returncode})")
        return
    if res.returncode != 0:
        raise RuntimeError(f"{name} ({san}) failed rc={res.returncode}:\n{res.stdout}\n{res.stderr}")
    print(f"PASS {name} ({san}): {res.stdout.strip()}")


def main() -> int:
    prod = build_source(mutate_no_copy=False)
    mutant = build_source(mutate_no_copy=True)
    with tempfile.TemporaryDirectory(prefix="metal-async-pso-") as tmp_str:
        tmp = Path(tmp_str)
        compile_and_run(tmp, "async_pso_asan", "address,undefined", prod)
        compile_and_run(tmp, "async_pso_sync0", "address,undefined", prod,
                        env_extra={"ANNIBALE_ASYNC_PSO_THREADS": "0"})
        compile_and_run(tmp, "async_pso_tsan", "thread", prod)
        compile_and_run(tmp, "mutant_no_copy", "address,undefined", mutant, expect_fail=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
