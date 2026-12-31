/* Combined NV12 textures own both Metal plane wrappers, including copied buffers. */
@interface AnnibaleMetalYUVTexture : AnnibaleMetalTexture {
	NSArray *_planes;
}
- (void)annibaleSetPlanes:(NSArray *)planes;
@end

@implementation AnnibaleMetalYUVTexture
- (void)annibaleSetPlanes:(NSArray *)planes { _planes = [planes retain]; }
- (void)dealloc
{
	/* AIR retains the plane resources; the wrappers retain their copied buffers. */
	[_planes release];
	[super dealloc];
}
@end


/*
 * Whether this surface has been imported before. A video arrives as a small pool of buffers that
 * cycles at frame rate, so a surface seen twice is one whose contents change: those are imported at
 * full size, which is also what happened before the averaging existed. A still picture is imported
 * once -- measured over a minute of scrolling, one import in sixty-four repeated -- so it stays
 * averaged for as long as the layer lives.
 */
#define RW_SURFACE_RING 128

static struct {
	uint32_t id[RW_SURFACE_RING];
	unsigned at;
} rw_surface_ring;

static uint32_t
rw_surface_id(void *surface)
{
	static uint32_t (*get_id)(void *);

	if (get_id == NULL)
		get_id = (uint32_t (*)(void *))dlsym(RTLD_DEFAULT, "IOSurfaceGetID");
	return (get_id != NULL && surface != NULL) ? get_id(surface) : 0;
}

static bool
rw_surface_is_hot(void *surface)
{
	uint32_t id = rw_surface_id(surface);

	if (id == 0)
		return false;
	for (unsigned i = 0; i < RW_SURFACE_RING; i++) {
		if (rw_surface_ring.id[i] == id)
			return true;
	}
	return false;
}

static void
rw_surface_note(void *surface)
{
	uint32_t id = rw_surface_id(surface);

	if (id == 0)
		return;
	for (unsigned i = 0; i < RW_SURFACE_RING; i++) {
		if (rw_surface_ring.id[i] == id)
			return;
	}
	rw_surface_ring.id[rw_surface_ring.at] = id;
	rw_surface_ring.at = (rw_surface_ring.at + 1) % RW_SURFACE_RING;
}

/* A 2x2 box average of one plane, written into a buffer half its width and height. */
static void
rw_downsample_plane(const uint8_t *src, size_t src_stride, unsigned sw, unsigned sh,
		unsigned bpp, uint8_t *dst, size_t dst_stride)
{
	unsigned dw = (sw + 1) / 2, dh = (sh + 1) / 2;

	for (unsigned y = 0; y < dh; y++) {
		unsigned y0 = 2 * y, y1 = (y0 + 1 < sh) ? y0 + 1 : y0;
		const uint8_t *r0 = src + (size_t)y0 * src_stride;
		const uint8_t *r1 = src + (size_t)y1 * src_stride;
		uint8_t *row = dst + (size_t)y * dst_stride;

		for (unsigned x = 0; x < dw; x++) {
			unsigned x0 = 2 * x, x1 = (x0 + 1 < sw) ? x0 + 1 : x0;

			for (unsigned c = 0; c < bpp; c++) {
				row[x * bpp + c] = (uint8_t)((r0[x0 * bpp + c] + r0[x1 * bpp + c] +
				    r1[x0 * bpp + c] + r1[x1 * bpp + c] + 2) >> 2);
			}
		}
	}
}

static id
rw_combined_yuv(AnnibaleMetalDevice *device, MTLTextureDescriptor *d, void *surface,
		NSUInteger plane, const struct rwa_texture_shape *shape)
{
	char why[256] = { 0 };
	unsigned matrix = 0;
	uint32_t (*get_format)(void *) = dlsym(RTLD_DEFAULT, "IOSurfaceGetPixelFormat");
	size_t (*get_width)(void *, size_t) = dlsym(RTLD_DEFAULT, "IOSurfaceGetWidthOfPlane");
	size_t (*get_height)(void *, size_t) = dlsym(RTLD_DEFAULT, "IOSurfaceGetHeightOfPlane");
	size_t (*get_count)(void *) = dlsym(RTLD_DEFAULT, "IOSurfaceGetPlaneCount");
	int (*get_matrix)(void *, unsigned *) = dlsym(RTLD_DEFAULT, "IOSurfaceGetYCbCrMatrix");
	bool ten_bit = shape->pixel_format == 505;
	bool yuv444 = shape->pixel_format == 503;
	if (!surface || plane != 0 || !get_format || !get_width || !get_height || !get_count ||
	    !get_matrix || !mesa.texture_combine_yuv || get_count(surface) != 2 ||
	    (shape->usage & ~0x15u) || shape->type != 2 || shape->mip_levels != 1 ||
	    shape->sample_count != 1 || shape->depth != 1 || shape->array_length != 1 ||
	    shape->width == 0 || shape->height == 0 ||
	    shape->width > get_width(surface, 0) || shape->height > get_height(surface, 0)) {
		rw_print("combined YCbCr requires a two-plane, single-level sampled surface: plane %lu of %zu, "
		    "format %u type %u %ux%u depth %u array %u mips %u samples %u usage %#x, plane 0 %zux%zu\n",
		    (unsigned long)plane, surface && get_count ? get_count(surface) : 0, shape->pixel_format,
		    shape->type, shape->width, shape->height, shape->depth, shape->array_length, shape->mip_levels,
		    shape->sample_count, shape->usage, surface && get_width ? get_width(surface, 0) : 0,
		    surface && get_height ? get_height(surface, 0) : 0);
		return nil;
	}
	uint32_t format = get_format(surface);
	bool valid_format = ten_bit ? (format == 0x78343230 || format == 0x78663230)
	                    : yuv444 ? (format == 0x34343466 || format == 0x34343476)
	                             : (format == 0x34323076 || format == 0x34323066);
	bool have_matrix = get_matrix(surface, &matrix) == 0;
	if (yuv444 && !have_matrix) {
		matrix = 6;
		have_matrix = true;
	}
	if (!valid_format || !have_matrix ||
	    (matrix != 0 && matrix != 1 && matrix != 5 && matrix != 6 && matrix != 9 && matrix != 10)) {
		rw_print("combined YCbCr unsupported surface format %#x matrix %u\n", format, matrix);
		return nil;
	}
	/* Native Metal uses BT.601 for an unspecified IOSurface matrix; 5 is BT.601 PAL/BG, 10 is BT.2020 CL. */
	if (matrix == 0 || matrix == 5)
		matrix = 6;
	else if (matrix == 10)
		matrix = 9;
	/*
	 * A 4:4:4 layer is imported at half size, averaged down on the processor as it is imported.
	 * The compositor samples the texture with normalised coordinates and filters it up, so the
	 * picture is a little softer while the pixels a layer touches drop to a quarter: this feed's
	 * frame time follows the pixels it fills (160 layers cost 30 ms a frame at full size).
	 *
	 * A smaller descriptor over the same IOSurface would NOT do this -- the import maps rows by
	 * pointer, so a half-width texture reads the left half of every row and stretches it, which
	 * showed up as a magenta half-image. The average below is what "half size" means.
	 */
	bool is420 = (format == 0x34323076 || format == 0x34323066);
	bool hot = rw_surface_is_hot(surface);
	/*
	 * 4:4:4 (the screenshots AppleJPEG hands over) is always averaged down. 4:2:0 is too, when it
	 * is a still picture: measured over a minute of scrolling, the feed's pictures arrive as 22
	 * 4:2:0 imports and one import in sixty-four repeats, while a surface imported twice is a
	 * video buffer cycling through its pool. Those stay full size, so a video plays exactly as it
	 * did before this existed.
	 */
	bool pack = yuv444 || (is420 && !ten_bit && shape->width >= 256 && shape->height >= 256 &&
	    !hot);

	id planes[2] = { nil, nil };
	if (pack) {
		void *(*plane_base)(void *, size_t) =
		    dlsym(RTLD_DEFAULT, "IOSurfaceGetBaseAddressOfPlane");
		size_t (*plane_row)(void *, size_t) = dlsym(RTLD_DEFAULT, "IOSurfaceGetBytesPerRowOfPlane");
		/* Luma arrives full size and chroma half size in 4:2:0 (full size in 4:4:4); each
		 * plane is halved again, so a layer touches a quarter of the pixels it used to. */
		unsigned sw[2], sh[2], dw[2], dh[2];
		const uint8_t *src[2];
		size_t stride[2];
		uint8_t *dst[2];

		sw[0] = shape->width;
		sh[0] = shape->height;
		sw[1] = yuv444 ? shape->width : (shape->width + 1) / 2;
		sh[1] = yuv444 ? shape->height : (shape->height + 1) / 2;
		for (unsigned p = 0; p < 2; p++) {
			dw[p] = (sw[p] + 1) / 2;
			dh[p] = (sh[p] + 1) / 2;
			src[p] = plane_base ? (const uint8_t *)plane_base(surface, p) : NULL;
			stride[p] = plane_row ? plane_row(surface, p) : 0;
			dst[p] = src[p] ? malloc((size_t)dw[p] * dh[p] * (p ? 2 : 1)) : NULL;
		}
		if (!dst[0] || !dst[1]) {
			free(dst[0]);
			free(dst[1]);
			rw_print("combined YUV: no memory for the half-size planes\n");
			return nil;
		}
		rw_downsample_plane(src[0], stride[0], sw[0], sh[0], 1, dst[0], dw[0]);
		rw_downsample_plane(src[1], stride[1], sw[1], sh[1], 2, dst[1], (size_t)dw[1] * 2);
		for (unsigned p = 0; p < 2; p++) {
			MTLTextureDescriptor *part = [d copy];
			part.pixelFormat = p ? MTLPixelFormatRG8Unorm : MTLPixelFormatR8Unorm;
			part.width = dw[p];
			part.height = dh[p];
			part.usage = MTLTextureUsageShaderRead;
			planes[p] = [device newTextureWithDescriptor:part];
			[part release];
			if (!planes[p]) break;
			[planes[p] replaceRegion:MTLRegionMake2D(0, 0, dw[p], dh[p]) mipmapLevel:0
			               withBytes:dst[p] bytesPerRow:(NSUInteger)(p ? dw[p] * 2 : dw[p])];
		}
		free(dst[0]);
		free(dst[1]);
		if (!planes[0] || !planes[1]) {
			[planes[0] release];
			return nil;
		}
		if (!yuv444) {
			/* First few 4:2:0 pictures say what was halved, so a wrong size shows up as a log
			 * line rather than as a soft picture somebody has to notice. */
			static unsigned said420;
			if (said420 < 8) {
				rw_print("combined 4:2:0 half %ux%u (from %ux%u) #%u\n", dw[0], dh[0],
				    shape->width, shape->height, said420++);
			}
		}
	}
	for (unsigned p = 0; !pack && p < 2; p++) {
		MTLTextureDescriptor *part = [d copy];
		part.pixelFormat = ten_bit ? (p ? MTLPixelFormatRG16Unorm : MTLPixelFormatR16Unorm)
		                           : (p ? MTLPixelFormatRG8Unorm : MTLPixelFormatR8Unorm);
		part.width = p ? (shape->width + 1) / 2 : shape->width;
		part.height = p ? (shape->height + 1) / 2 : shape->height;
		part.usage = MTLTextureUsageShaderRead;
		planes[p] = [device newTextureWithDescriptor:part iosurface:surface plane:p];
		[part release];
		if (!planes[p]) {
			[planes[0] release];
					return nil;
		}
	}
	rw_surface_note(surface);
	bool full_range = (format == 0x34323066 || format == 0x78663230 || format == 0x34343466);
	struct rwa_texture *combined = mesa.texture_combine_yuv([planes[0] mesaTexture],
		[planes[1] mesaTexture], full_range, matrix, why, sizeof(why));
	AnnibaleMetalYUVTexture *texture = nil;
	if (combined) {
		/* Full-size chroma is the 4:4:4 pair AppleJPEG hands the window server; the first few
		 * say which FourCC, range and matrix arrived, since a wrong one shows as white. */
		static unsigned said444;
		if (yuv444 && said444 < 8)
			rw_print("combined 4:4:4 #%u: %ux%u FourCC %#x full_range %d matrix %u\n", said444++,
			    shape->width, shape->height, format, full_range, matrix);
		texture = [[AnnibaleMetalYUVTexture alloc] initWithAnnibaleDevice:device
			texture:combined shape:shape iosurface:surface plane:0];
		[texture annibaleSetPlanes:@[planes[0], planes[1]]];
	} else {
		rw_print("combined %s: %s\n", yuv444 ? "4:4:4" : "NV12", why);
	}
	[planes[0] release];
	[planes[1] release];
	return texture;
}
