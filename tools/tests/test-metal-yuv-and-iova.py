#!/usr/bin/env python3
"""Host ASan+UBSan contract tests for Wave 2 YUV video IOSurface and MTLBuffer.gpuAddress:
1. 3-plane 'y420' / 'f420' I420 IOSurface plane 0..2 R8Unorm/A8Unorm/R8Unorm_sRGB/integer alias binding.
2. 2-plane '420v' / '420f' NV12 plane 0 A8Unorm/R8Unorm_sRGB, plane 1 RG8Unorm_sRGB, and 1-plane A008/L008/LA08.
3. rw_surface_through_copy omitting MTLTextureUsageRenderTarget on MTLPixelFormatA8Unorm and reusing canonical copy.
4. -newTextureWithDescriptor:iosurface:plane:slice: forwarding slice == 0 and declining slice != 0 cleanly.
5. rw_combined_yuv accepting CICP matrices 2 (-> 6 BT.601) and 7 (-> 1 BT.709) and relaxing read-only usage bits.
6. AnnibaleMetalBuffer -gpuAddress populated via mesa.buffer_gpu_address across all three Mesa-backed initializers.
"""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / "tools/userland-driver"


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
#import <IOSurface/IOSurface.h>
#import <IOKit/IOKitLib.h>
#import <Metal/Metal.h>
#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "annibale_drawable.h"

extern size_t IOSurfaceGetOffsetOfPlane(IOSurfaceRef, size_t);

struct rwa_device { int dummy; };
struct rwa_buffer { uint64_t iova; size_t size; void *mem; void *mirror; bool destroyed; };
struct rwa_texture { unsigned fmt; unsigned matrix; bool full_range; };
struct rwa_texture_shape {
    unsigned pixel_format, type, width, height, depth;
    unsigned array_length, mip_levels, sample_count, usage;
};

#define kMsmGemNew   0x42
#define kMsmGemInfo  0x43
#define kDrmGemClose 0x09
#define MSM_INFO_GET_IOVA 0x01
struct gem_new  { uint64_t size; uint32_t flags, handle; };
struct gem_info { uint32_t handle, info; uint64_t value; };
struct gem_close { uint32_t handle, pad; };

static unsigned checks, failures, log_lines;
static uint64_t rw_dealloc_count;
static int64_t rw_buffers_alive;

static void check(const char *name, bool ok) {
    checks++;
    if (!ok) {
        failures++;
        fprintf(stderr, "FAIL %s\n", name);
    } else {
        printf("PASS %s\n", name);
    }
}

static void rw_print(const char *fmt, ...) {
    (void)fmt;
    log_lines++;
}

static bool rw_dealloc_print(void) { return false; }

#define RW_ONCE(...) do { \
    static int rw_said_; \
    if (!__atomic_exchange_n(&rw_said_, 1, __ATOMIC_RELAXED)) rw_print(__VA_ARGS__); \
} while (0)

/* Export IOSurfaceGetYCbCrMatrix override via RTLD_DEFAULT so rw_combined_yuv tests exact CICP codes. */
static int g_mock_matrix_rc;
static unsigned g_mock_matrix_val;
__attribute__((visibility("default"), used))
int IOSurfaceGetYCbCrMatrix(void *surface, unsigned *out) {
    (void)surface;
    if (g_mock_matrix_rc == 0 && out != NULL)
        *out = g_mock_matrix_val;
    return g_mock_matrix_rc;
}

static struct {
    struct rwa_texture *(*texture_combine_yuv)(struct rwa_texture *, struct rwa_texture *,
        bool, unsigned, char *, size_t);
    void *texture_view;
    struct rwa_buffer *(*buffer_create)(struct rwa_device *, size_t, char *, size_t);
    void *(*buffer_map)(struct rwa_buffer *);
    uint64_t (*buffer_gpu_address)(struct rwa_buffer *);
    void (*buffer_destroy)(struct rwa_buffer *);
    struct rwa_buffer *(*buffer_from_memory)(struct rwa_device *, void *, size_t, char *, size_t);
    struct rwa_buffer *(*buffer_from_surface)(struct rwa_device *, int, size_t, char *, size_t);
    void (*buffer_set_mirror)(struct rwa_buffer *, void *);
} mesa;

static bool g_mesa_on = true;
static bool g_allow_from_memory = true;
static bool mesa_available(void) { return g_mesa_on; }

static unsigned g_combine_calls, g_last_combined_matrix;
static bool g_last_combined_full;
static struct rwa_texture g_combined_tex = { .fmt = 500 };

static struct rwa_texture *mock_combine_yuv(struct rwa_texture *y, struct rwa_texture *uv,
    bool full_range, unsigned matrix, char *why, size_t why_size) {
    if (!y || !uv || (matrix != 1 && matrix != 6 && matrix != 9)) {
        snprintf(why, why_size, "bad combine args");
        return NULL;
    }
    g_combine_calls++;
    g_last_combined_matrix = matrix;
    g_last_combined_full = full_range;
    return &g_combined_tex;
}

static uint64_t g_next_iova = 0x500010000ULL;
static struct rwa_buffer *mock_buf_create(struct rwa_device *d, size_t sz, char *why, size_t wsz) {
    (void)d; (void)why; (void)wsz;
    struct rwa_buffer *b = calloc(1, sizeof(*b));
    b->size = sz;
    b->mem = calloc(1, sz ? sz : 1);
    b->iova = g_next_iova;
    g_next_iova += 0x10000ULL;
    return b;
}
static struct rwa_buffer *mock_buf_from_mem(struct rwa_device *d, void *mem, size_t sz, char *w, size_t ws) {
    (void)d; (void)w; (void)ws;
    if (!g_allow_from_memory)
        return NULL;
    struct rwa_buffer *b = calloc(1, sizeof(*b));
    b->size = sz;
    b->mem = mem;
    b->iova = g_next_iova;
    g_next_iova += 0x10000ULL;
    return b;
}
static struct rwa_buffer *mock_buf_from_surf(struct rwa_device *d, int sid, size_t sz, char *w, size_t ws) {
    (void)d; (void)w; (void)ws;
    if (sid <= 0)
        return NULL;
    struct rwa_buffer *b = calloc(1, sizeof(*b));
    b->size = sz;
    b->mem = calloc(1, sz ? sz : 1);
    b->iova = g_next_iova;
    g_next_iova += 0x10000ULL;
    return b;
}
static void *mock_buf_map(struct rwa_buffer *b) { return b->mem; }
static uint64_t mock_buf_iova(struct rwa_buffer *b) { return b->iova; }
static void mock_buf_mirror(struct rwa_buffer *b, void *m) { b->mirror = m; }
static void mock_buf_destroy(struct rwa_buffer *b) {
    if (b->mem != NULL && b->mirror == NULL && !g_allow_from_memory) {
        free(b->mem);
    } else if (b->mem != NULL && b->iova != 0) {
        /* only free mock-allocated backing when not caller pointer */
    }
    free(b);
}

@class AnnibaleMetalDevice;
@interface AnnibaleMetalTexture : NSObject {
@public
    struct rwa_texture *_tex;
    struct rwa_texture_shape _shape;
    void *_surface;
    NSUInteger _plane;
    id _buffer;
    NSUInteger _bufferOffset, _bufferBytesPerRow;
}
- (instancetype)initWithAnnibaleDevice:(AnnibaleMetalDevice *)dev
                               texture:(struct rwa_texture *)tex
                                 shape:(const struct rwa_texture_shape *)shape
                             iosurface:(void *)surface
                                 plane:(NSUInteger)plane;
- (struct rwa_texture *)mesaTexture;
- (NSUInteger)usage;
- (id)buffer;
- (NSUInteger)bufferOffset;
- (NSUInteger)bufferBytesPerRow;
- (void)annibaleSetSurface:(void *)s plane:(NSUInteger)p;
- (id)annibaleViewWithPixelFormat:(NSUInteger)fmt levels:(NSRange)lv slices:(NSRange)sl
                             type:(NSUInteger)tp swizzle:(MTLTextureSwizzleChannels)sw;
@end

@implementation AnnibaleMetalTexture
- (instancetype)initWithAnnibaleDevice:(AnnibaleMetalDevice *)dev
                               texture:(struct rwa_texture *)tex
                                 shape:(const struct rwa_texture_shape *)shape
                             iosurface:(void *)surface
                                 plane:(NSUInteger)plane {
    (void)dev;
    self = [super init];
    if (self) {
        _tex = tex;
        if (shape) _shape = *shape;
        _surface = surface;
        _plane = plane;
    }
    return self;
}
- (struct rwa_texture *)mesaTexture { return _tex; }
- (NSUInteger)usage { return _shape.usage; }
- (id)buffer { return _buffer; }
- (NSUInteger)bufferOffset { return _bufferOffset; }
- (NSUInteger)bufferBytesPerRow { return _bufferBytesPerRow; }
- (void)annibaleSetSurface:(void *)s plane:(NSUInteger)p { _surface = s; _plane = p; }
- (id)annibaleViewWithPixelFormat:(NSUInteger)fmt levels:(NSRange)lv slices:(NSRange)sl
                             type:(NSUInteger)tp swizzle:(MTLTextureSwizzleChannels)sw {
    (void)lv; (void)sl; (void)sw;
    struct rwa_texture_shape vs = _shape;
    vs.pixel_format = (unsigned)fmt;
    vs.type = (unsigned)tp;
    return [[AnnibaleMetalTexture alloc] initWithAnnibaleDevice:nil texture:_tex shape:&vs
                                                      iosurface:_surface plane:_plane];
}
- (void)dealloc {
    [_buffer release];
    [super dealloc];
}
@end

static unsigned g_copy_buffers_made;
static NSUInteger g_last_buf_tex_usage;

@interface MockCopyBuffer : NSObject {
    void (^_deallocBlock)(void *, NSUInteger);
    void *_ptr;
    NSUInteger _len;
}
- (instancetype)initWithBytes:(void *)b length:(NSUInteger)l
                  deallocator:(void (^)(void *, NSUInteger))d;
- (id)newTextureWithDescriptor:(MTLTextureDescriptor *)desc
                        offset:(NSUInteger)offset
                   bytesPerRow:(NSUInteger)row;
@end

@implementation MockCopyBuffer
- (instancetype)initWithBytes:(void *)b length:(NSUInteger)l
                  deallocator:(void (^)(void *, NSUInteger))d {
    self = [super init];
    if (self) {
        _ptr = b;
        _len = l;
        _deallocBlock = [d copy];
        g_copy_buffers_made++;
    }
    return self;
}
- (id)newTextureWithDescriptor:(MTLTextureDescriptor *)desc
                        offset:(NSUInteger)offset
                   bytesPerRow:(NSUInteger)row {
    g_last_buf_tex_usage = [desc usage];
    /* PIPE_FORMAT_A8_UNORM is not a render target; forcing RenderTarget must never happen. */
    if ([desc pixelFormat] == MTLPixelFormatA8Unorm &&
        ([desc usage] & MTLTextureUsageRenderTarget) != 0) {
        return nil;
    }
    static struct rwa_texture dummy_plane_tex = { .fmt = 1 };
    struct rwa_texture_shape sh = {
        .pixel_format = (unsigned)[desc pixelFormat],
        .type = (unsigned)[desc textureType],
        .width = (unsigned)[desc width],
        .height = (unsigned)[desc height],
        .depth = 1, .array_length = 1, .mip_levels = 1, .sample_count = 1,
        .usage = (unsigned)[desc usage],
    };
    AnnibaleMetalTexture *t = [[AnnibaleMetalTexture alloc] initWithAnnibaleDevice:nil
        texture:&dummy_plane_tex shape:&sh iosurface:NULL plane:0];
    t->_buffer = [self retain];
    t->_bufferOffset = offset;
    t->_bufferBytesPerRow = row;
    return t;
}
- (void)dealloc {
    if (_deallocBlock) {
        _deallocBlock(_ptr, _len);
        [_deallocBlock release];
    }
    [super dealloc];
}
@end

static unsigned g_plane_imports;
static NSUInteger g_last_plane_imported;

@interface AnnibaleMetalDevice : NSObject {
@public
    struct rwa_device *_mesa;
}
- (struct rwa_device *)mesaDevice;
- (id)newBufferWithBytesNoCopy:(void *)bytes length:(NSUInteger)length
                       options:(NSUInteger)options
                   deallocator:(void (^)(void *, NSUInteger))deallocator;
- (id)newTextureWithDescriptor:(MTLTextureDescriptor *)d iosurface:(void *)s plane:(NSUInteger)p;
- (id)newTextureWithDescriptor:(MTLTextureDescriptor *)d iosurface:(void *)s
                         plane:(NSUInteger)p slice:(NSUInteger)slice;
@end

@implementation AnnibaleMetalDevice
- (struct rwa_device *)mesaDevice { return _mesa; }
- (id)newBufferWithBytesNoCopy:(void *)bytes length:(NSUInteger)length
                       options:(NSUInteger)options
                   deallocator:(void (^)(void *, NSUInteger))deallocator {
    (void)options;
    return [[MockCopyBuffer alloc] initWithBytes:bytes length:length deallocator:deallocator];
}
- (id)newTextureWithDescriptor:(MTLTextureDescriptor *)d iosurface:(void *)s plane:(NSUInteger)p {
    g_plane_imports++;
    g_last_plane_imported = p;
    static struct rwa_texture plane_tex[3] = {
        { .fmt = 10 }, { .fmt = 30 }, { .fmt = 10 }
    };
    struct rwa_texture_shape sh = {
        .pixel_format = (unsigned)[d pixelFormat], .type = 2,
        .width = (unsigned)[d width], .height = (unsigned)[d height],
        .depth = 1, .array_length = 1, .mip_levels = 1, .sample_count = 1,
        .usage = (unsigned)[d usage],
    };
    return [[AnnibaleMetalTexture alloc] initWithAnnibaleDevice:self
        texture:&plane_tex[p < 3 ? p : 0] shape:&sh iosurface:s plane:p];
}
'''

MID_BUFFER = r'''
@interface _MTLResource : NSObject
@end
@implementation _MTLResource
@end

@interface AnnibaleMetalBuffer : _MTLResource {
@public
    AnnibaleMetalDevice *_owner;
    io_connect_t _gpu;
    uint32_t _handle;
    uint64_t _iova;
    void *_contents;
    NSUInteger _length;
    struct rwa_buffer *_mesa;
    int _responsibleProcess;
    void (^_callerDeallocator)(void *, NSUInteger);
    void *_callerBytes;
    CFTypeRef _iosurface;
}
@property (readonly) struct rwa_buffer *mesaBuffer;
- (instancetype)initWithDevice:(AnnibaleMetalDevice *)device gpu:(io_connect_t)gpu length:(NSUInteger)length;
- (instancetype)initWithDevice:(AnnibaleMetalDevice *)device gpu:(io_connect_t)gpu
                         bytes:(const void *)bytes length:(NSUInteger)length
                   deallocator:(void (^)(void *, NSUInteger))deallocator;
- (instancetype)initWithDevice:(AnnibaleMetalDevice *)device iosurface:(void *)surface;
- (uint64_t)gpuAddress;
- (void *)contents;
- (NSUInteger)length;
@end
'''

MAIN = r'''
- (void *)contents    { return _contents; }
- (NSUInteger)length  { return _length; }
- (uint64_t)gpuAddress { return _iova; }
@end

static IOSurfaceRef make_planar_surface(uint32_t fourcc, unsigned w, unsigned h,
                                        unsigned planes, const unsigned *pw,
                                        const unsigned *ph, const unsigned *pe,
                                        const unsigned *pr) {
    NSMutableArray *info = [NSMutableArray arrayWithCapacity:planes];
    size_t off = 0;
    for (unsigned i = 0; i < planes; i++) {
        size_t sz = (size_t)pr[i] * ph[i];
        [info addObject:@{
            (id)kIOSurfacePlaneWidth: @(pw[i]),
            (id)kIOSurfacePlaneHeight: @(ph[i]),
            (id)kIOSurfacePlaneBytesPerElement: @(pe[i]),
            (id)kIOSurfacePlaneBytesPerRow: @(pr[i]),
            (id)kIOSurfacePlaneOffset: @(off),
            (id)kIOSurfacePlaneSize: @(sz),
        }];
        off = (off + sz + 63) & ~(size_t)63;
    }
    size_t alloc_sz = (off + 4095) & ~(size_t)4095;
    IOSurfaceRef s = IOSurfaceCreate((CFDictionaryRef)@{
        (id)kIOSurfaceWidth: @(w),
        (id)kIOSurfaceHeight: @(h),
        (id)kIOSurfacePixelFormat: @(fourcc),
        (id)kIOSurfaceAllocSize: @(alloc_sz),
        (id)kIOSurfacePlaneInfo: info,
    });
    assert(s != NULL);
    return s;
}

static IOSurfaceRef make_single_surface(uint32_t fourcc, unsigned w, unsigned h,
                                        unsigned bpp, unsigned row) {
    size_t alloc_sz = ((size_t)row * h + 4095) & ~(size_t)4095;
    IOSurfaceRef s = IOSurfaceCreate((CFDictionaryRef)@{
        (id)kIOSurfaceWidth: @(w),
        (id)kIOSurfaceHeight: @(h),
        (id)kIOSurfaceBytesPerElement: @(bpp),
        (id)kIOSurfaceBytesPerRow: @(row),
        (id)kIOSurfacePixelFormat: @(fourcc),
        (id)kIOSurfaceAllocSize: @(alloc_sz),
    });
    assert(s != NULL);
    return s;
}

int main(void) {
    @autoreleasepool {
        char why[768] = { 0 };
        uint32_t fcc = 0;
        unsigned bpp = 0;

        /* 1. Single-plane A8Unorm (1) and RG8Unorm_sRGB (31) in ann_formats[]. */
        check("ann_format_of_metal(A8Unorm=1) -> A008 1B",
              ann_format_of_metal(1, &fcc, &bpp, why, sizeof(why)) == 0 &&
              fcc == 'A008' && bpp == 1);
        check("ann_format_of_metal(RG8Unorm_sRGB=31) -> LA08 2B",
              ann_format_of_metal(31, &fcc, &bpp, why, sizeof(why)) == 0 &&
              fcc == 'LA08' && bpp == 2);

        IOSurfaceRef s_a008 = make_single_surface('A008', 64, 32, 1, 64);
        IOSurfaceRef s_l008 = make_single_surface('L008', 64, 32, 1, 64);
        IOSurfaceRef s_la08 = make_single_surface('LA08', 64, 32, 2, 128);
        struct ann_surface sel;
        void *base = NULL;
        struct ann_texture_shape sh_a8 = { 1, 2, 64, 32, 1, 1, 1, 1, 1 };
        struct ann_texture_shape sh_rg8s = { 31, 2, 64, 32, 1, 1, 1, 1, 1 };
        check("1-plane A008 bound as A8Unorm",
              ann_surface_plane(s_a008, 0, &sh_a8, &sel, &base, why, sizeof(why)) == 0);
        check("1-plane L008 bound as A8Unorm",
              ann_surface_plane(s_l008, 0, &sh_a8, &sel, &base, why, sizeof(why)) == 0);
        check("1-plane LA08 bound as RG8Unorm_sRGB",
              ann_surface_plane(s_la08, 0, &sh_rg8s, &sel, &base, why, sizeof(why)) == 0);
        CFRelease(s_a008);
        CFRelease(s_l008);
        CFRelease(s_la08);

        /* 2. 3-plane I420 ('y420' and 'f420'), including 576x1024 (288B chroma stride). */
        const uint32_t i420_tags[2] = { 'y420', 'f420' };
        for (unsigned t = 0; t < 2; t++) {
            unsigned pw[3] = { 576, 288, 288 };
            unsigned ph[3] = { 1024, 512, 512 };
            unsigned pe[3] = { 1, 1, 1 };
            unsigned pr[3] = { 576, 288, 288 };
            IOSurfaceRef s_i420 = make_planar_surface(i420_tags[t], 576, 1024, 3, pw, ph, pe, pr);
            const unsigned ok_fmts[4] = { 10, 1, 11, 13 };
            bool all_ok = true;
            for (unsigned p = 0; p < 3; p++) {
                for (unsigned fi = 0; fi < 4; fi++) {
                    struct ann_texture_shape sh = { ok_fmts[fi], 2, pw[p], ph[p], 1, 1, 1, 1, 1 };
                    base = NULL;
                    if (ann_surface_plane(s_i420, p, &sh, &sel, &base, why, sizeof(why)) != 0 ||
                        sel.planes != 3 || sel.rowBytes != pr[p] ||
                        (char *)base + sel.offset != (char *)IOSurfaceGetBaseAddressOfPlane(s_i420, p)) {
                        all_ok = false;
                    }
                }
                /* Packed R32Uint (53) row view: width / 4 covers 4 bytes per texel. */
                struct ann_texture_shape sh_u32 = { 53, 2, pw[p] / 4, ph[p], 1, 1, 1, 1, 1 };
                if (ann_surface_plane(s_i420, p, &sh_u32, &sel, &base, why, sizeof(why)) != 0)
                    all_ok = false;
            }
            check(t == 0 ? "3-plane y420 plane 0..2 R8/A8/sRGB/R32Uint accepted"
                         : "3-plane f420 plane 0..2 R8/A8/sRGB/R32Uint accepted", all_ok);

            struct ann_texture_shape sh_bad_plane = { 10, 2, 288, 512, 1, 1, 1, 1, 1 };
            check("I420 plane 3 out-of-range rejected",
                  ann_surface_plane(s_i420, 3, &sh_bad_plane, &sel, NULL, why, sizeof(why)) != 0);

            struct ann_texture_shape sh_bad_fmt = { 30, 2, 288, 512, 1, 1, 1, 1, 1 };
            why[0] = '\0';
            check("I420 RG8Unorm (30) rejected by name",
                  ann_surface_plane(s_i420, 1, &sh_bad_fmt, &sel, NULL, why, sizeof(why)) != 0 &&
                  strstr(why, "I420 plane") != NULL);

            if (t == 0) {
                /* 3. rw_surface_through_copy on 288-byte chroma plane with A8Unorm (1). */
                struct ann_texture_shape sh_p1_a8 = { 1, 2, 288, 512, 1, 1, 1, 1, 0 };
                assert(ann_surface_plane(s_i420, 1, &sh_p1_a8, &sel, &base, why, sizeof(why)) == 0);
                struct rwa_device dummy_mesa = { 1 };
                AnnibaleMetalDevice *dev = [AnnibaleMetalDevice new];
                dev->_mesa = &dummy_mesa;
                mesa.texture_view = (void *)1;
                MTLTextureDescriptor *td = [MTLTextureDescriptor
                    texture2DDescriptorWithPixelFormat:MTLPixelFormatA8Unorm
                                                 width:288 height:512 mipmapped:NO];
                td.usage = MTLTextureUsageUnknown;
                g_copy_buffers_made = 0;
                id c1 = rw_surface_through_copy(dev, td, s_i420, 1, &sel, base);
                check("rw_surface_through_copy A8Unorm omits RenderTarget and succeeds",
                      c1 != nil && (g_last_buf_tex_usage & MTLTextureUsageRenderTarget) == 0);
                id c2 = rw_surface_through_copy(dev, td, s_i420, 1, NULL, NULL);
                check("rw_surface_through_copy A8Unorm reuses active canonical texture",
                      c2 == c1 && g_copy_buffers_made == 1);
                [c2 release];
                [c1 release];

                /* 4. -newTextureWithDescriptor:iosurface:plane:slice: */
                g_plane_imports = 0;
                id sl0 = [dev newTextureWithDescriptor:td iosurface:s_i420 plane:2 slice:0];
                check("plane:slice:0 forwards to plane:2",
                      sl0 != nil && g_plane_imports == 1 && g_last_plane_imported == 2);
                [sl0 release];
                unsigned logs_before = log_lines;
                id sl1 = [dev newTextureWithDescriptor:td iosurface:s_i420 plane:2 slice:1];
                id sl2 = [dev newTextureWithDescriptor:td iosurface:s_i420 plane:2 slice:2];
                check("plane:slice:nonzero returns nil and logs RW_ONCE",
                      sl1 == nil && sl2 == nil && g_plane_imports == 1 &&
                      log_lines == logs_before + 1);
                [dev release];
            }
            CFRelease(s_i420);
        }

        /* 5. 2-plane NV12 ('420v' and '420f') A8Unorm / R8Unorm_sRGB / RG8Unorm_sRGB + rw_combined_yuv. */
        {
            unsigned pw[2] = { 640, 320 }, ph[2] = { 360, 180 }, pe[2] = { 1, 2 }, pr[2] = { 640, 640 };
            IOSurfaceRef s_nv12 = make_planar_surface('420v', 640, 360, 2, pw, ph, pe, pr);
            struct ann_texture_shape p0_a8 = { 1, 2, 640, 360, 1, 1, 1, 1, 1 };
            struct ann_texture_shape p0_srgb = { 11, 2, 640, 360, 1, 1, 1, 1, 1 };
            struct ann_texture_shape p1_srgb = { 31, 2, 320, 180, 1, 1, 1, 1, 1 };
            struct ann_texture_shape p0_wrong = { 31, 2, 640, 360, 1, 1, 1, 1, 1 };
            check("NV12 plane 0 accepts A8Unorm (1) and R8Unorm_sRGB (11)",
                  ann_surface_plane(s_nv12, 0, &p0_a8, &sel, NULL, why, sizeof(why)) == 0 &&
                  ann_surface_plane(s_nv12, 0, &p0_srgb, &sel, NULL, why, sizeof(why)) == 0);
            check("NV12 plane 1 accepts RG8Unorm_sRGB (31) and rejects cross-plane",
                  ann_surface_plane(s_nv12, 1, &p1_srgb, &sel, NULL, why, sizeof(why)) == 0 &&
                  ann_surface_plane(s_nv12, 0, &p0_wrong, &sel, NULL, why, sizeof(why)) != 0);

            struct rwa_device dummy_mesa = { 1 };
            AnnibaleMetalDevice *dev = [AnnibaleMetalDevice new];
            dev->_mesa = &dummy_mesa;
            mesa.texture_combine_yuv = mock_combine_yuv;
            MTLTextureDescriptor *yd = [MTLTextureDescriptor
                texture2DDescriptorWithPixelFormat:(MTLPixelFormat)500
                                             width:640 height:360 mipmapped:NO];
            struct rwa_texture_shape ysh = { 500, 2, 640, 360, 1, 1, 1, 1, 0x41 };
            g_mock_matrix_rc = 0;
            g_mock_matrix_val = 2; /* CICP Unspecified -> BT.601 (6) */
            id yt2 = rw_combined_yuv(dev, yd, s_nv12, 0, &ysh);
            check("rw_combined_yuv maps CICP matrix 2 -> 6 and allows SPI read usage 0x41",
                  yt2 != nil && g_last_combined_matrix == 6 && !g_last_combined_full);
            [yt2 release];

            g_mock_matrix_val = 7; /* SMPTE 240M -> BT.709 (1) */
            id yt7 = rw_combined_yuv(dev, yd, s_nv12, 0, &ysh);
            check("rw_combined_yuv maps CICP matrix 7 -> 1",
                  yt7 != nil && g_last_combined_matrix == 1);
            [yt7 release];

            g_mock_matrix_val = 3;
            check("rw_combined_yuv rejects unsupported CICP matrix 3",
                  rw_combined_yuv(dev, yd, s_nv12, 0, &ysh) == nil);

            g_mock_matrix_val = 1;
            ysh.usage = MTLTextureUsageShaderRead | MTLTextureUsageShaderWrite;
            check("rw_combined_yuv rejects MTLTextureUsageShaderWrite",
                  rw_combined_yuv(dev, yd, s_nv12, 0, &ysh) == nil);
            [dev release];
            CFRelease(s_nv12);
        }

        /* 6. AnnibaleMetalBuffer -gpuAddress across all three Mesa-backed initializers. */
        {
            struct rwa_device dummy_mesa = { 1 };
            AnnibaleMetalDevice *dev = [AnnibaleMetalDevice new];
            dev->_mesa = &dummy_mesa;
            mesa.buffer_create = mock_buf_create;
            mesa.buffer_map = mock_buf_map;
            mesa.buffer_gpu_address = mock_buf_iova;
            mesa.buffer_destroy = mock_buf_destroy;
            mesa.buffer_from_memory = mock_buf_from_mem;
            mesa.buffer_from_surface = mock_buf_from_surf;
            mesa.buffer_set_mirror = mock_buf_mirror;

            AnnibaleMetalBuffer *b1 = [[AnnibaleMetalBuffer alloc] initWithDevice:dev gpu:0 length:4096];
            check("initWithDevice:gpu:length: populates gpuAddress",
                  b1 != nil && [b1 gpuAddress] == 0x500010000ULL && [b1 mesaBuffer]->iova == [b1 gpuAddress]);
            [b1 release];

            void *aligned = NULL;
            assert(posix_memalign(&aligned, 4096, 4096) == 0);
            __block unsigned dealloc_hits = 0;
            g_allow_from_memory = true;
            AnnibaleMetalBuffer *b2 = [[AnnibaleMetalBuffer alloc] initWithDevice:dev gpu:0
                bytes:aligned length:4096 deallocator:^(void *p, NSUInteger l) {
                    if (p == aligned && l == 4096) dealloc_hits++;
                }];
            check("initWithDevice:gpu:bytes:length:deallocator: (own) populates gpuAddress",
                  b2 != nil && [b2 gpuAddress] == 0x500020000ULL);
            [b2 release];
            check("deallocator invoked on release", dealloc_hits == 1);

            g_allow_from_memory = false;
            AnnibaleMetalBuffer *b3 = [[AnnibaleMetalBuffer alloc] initWithDevice:dev gpu:0
                bytes:aligned length:256 deallocator:nil];
            check("initWithDevice:gpu:bytes:length:deallocator: (copy fallback) populates gpuAddress",
                  b3 != nil && [b3 gpuAddress] == 0x500030000ULL);
            [b3 release];
            free(aligned);

            IOSurfaceRef sb = make_single_surface('BGRA', 32, 32, 4, 128);
            AnnibaleMetalBuffer *b4 = [[AnnibaleMetalBuffer alloc] initWithDevice:dev iosurface:sb];
            check("initWithDevice:iosurface: populates gpuAddress",
                  b4 != nil && [b4 gpuAddress] == 0x500040000ULL);
            [b4 release];

            mesa.buffer_gpu_address = NULL;
            AnnibaleMetalBuffer *b5 = [[AnnibaleMetalBuffer alloc] initWithDevice:dev gpu:0 length:4096];
            check("missing rwa_buffer_gpu_address symbol reports 0 without spoofing CPU VA",
                  b5 != nil && [b5 gpuAddress] == 0 && [b5 contents] != NULL);
            [b5 release];
            CFRelease(sb);
            [dev release];
        }

        printf("RESULT checks=%u failures=%u\n", checks, failures);
        return failures ? 1 : 0;
    }
}
'''


def main() -> int:
    tex_inc = DRIVER / "annibalemetal_texture.inc"
    yuv_inc = DRIVER / "annibalemetal_yuv.inc"
    buf_inc = DRIVER / "annibalemetal_buffer_pipeline.inc"
    drawable_m = DRIVER / "annibaledrawable.m"

    code = (
        PREFIX
        + extract(tex_inc, "- (id)newTextureWithDescriptor:(MTLTextureDescriptor *)d\n\t\t     iosurface:(void *)s\n\t\t\t plane:(NSUInteger)p\n\t\t\t slice:(NSUInteger)slice")
        + "\n@end\n"
        + extract(tex_inc, "static id\nrw_surface_through_copy(")
        + "\n"
        + yuv_inc.read_text()
        + "\n"
        + MID_BUFFER
        + extract(buf_inc, "static uint64_t\nrw_mesa_buffer_iova(")
        + "\n@implementation AnnibaleMetalBuffer\n"
        + extract(buf_inc, "- (instancetype)initWithDevice:(AnnibaleMetalDevice *)device\n\t\t\t   gpu:(io_connect_t)gpu\n\t\t\tlength:(NSUInteger)length")
        + "\n"
        + extract(buf_inc, "- (struct rwa_buffer *)mesaBuffer")
        + "\n"
        + extract(buf_inc, "- (instancetype)initWithDevice:(AnnibaleMetalDevice *)device\n\t\t\t   gpu:(io_connect_t)gpu\n\t\t\t bytes:(const void *)bytes")
        + "\n"
        + extract(buf_inc, "- (instancetype)initWithDevice:(AnnibaleMetalDevice *)device\n\t\t     iosurface:(void *)surface")
        + "\n"
        + extract(buf_inc, "- (void)dealloc")
        + MAIN
    )

    with tempfile.TemporaryDirectory(prefix="metal-yuv-iova-") as tmp:
        src = Path(tmp) / "test.m"
        exe = Path(tmp) / "test"
        src.write_text(code)
        subprocess.run(
            [
                "xcrun", "-sdk", "macosx", "clang", "-fno-objc-arc", "-fblocks",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-Wno-deprecated-declarations", "-Wno-multichar",
                "-fsanitize=address,undefined",
                "-I", str(DRIVER),
                str(src), str(drawable_m),
                "-framework", "Foundation", "-framework", "IOKit",
                "-framework", "IOSurface", "-framework", "Metal",
                "-o", str(exe),
            ],
            check=True,
        )
        res = subprocess.run([str(exe)], check=True, text=True, capture_output=True)
        print(res.stdout, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
