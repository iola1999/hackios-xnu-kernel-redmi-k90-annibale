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
	id planes[2] = { nil, nil };
	if (yuv444) {
		void *(*plane_base)(void *, size_t) =
		    dlsym(RTLD_DEFAULT, "IOSurfaceGetBaseAddressOfPlane");
		size_t (*plane_row)(void *, size_t) = dlsym(RTLD_DEFAULT, "IOSurfaceGetBytesPerRowOfPlane");
		unsigned hw = (shape->width + 1) / 2, hh = (shape->height + 1) / 2;
		const uint8_t *src_y = plane_base ? (const uint8_t *)plane_base(surface, 0) : NULL;
		const uint8_t *src_c = plane_base ? (const uint8_t *)plane_base(surface, 1) : NULL;
		size_t stride_y = plane_row ? plane_row(surface, 0) : 0;
		size_t stride_c = plane_row ? plane_row(surface, 1) : 0;
		uint8_t *dst_y = src_y && hw && hh ? malloc((size_t)hw * hh) : NULL;
		uint8_t *dst_c = src_c ? malloc((size_t)hw * hh * 2) : NULL;
		if (!dst_y || !dst_c) {
			free(dst_y);
			free(dst_c);
			rw_print("combined 4:4:4: no memory for the half-size planes\n");
			return nil;
		}
		for (unsigned y = 0; y < hh; y++) {
			unsigned y0 = 2 * y, y1 = (2 * y + 1 < shape->height) ? 2 * y + 1 : 2 * y;
			const uint8_t *r0 = src_y + (size_t)y0 * stride_y;
			const uint8_t *r1 = src_y + (size_t)y1 * stride_y;
			const uint8_t *c0 = src_c + (size_t)y0 * stride_c;
			const uint8_t *c1 = src_c + (size_t)y1 * stride_c;
			uint8_t *row_y = dst_y + (size_t)y * hw;
			uint8_t *row_c = dst_c + (size_t)y * hw * 2;
			for (unsigned x = 0; x < hw; x++) {
				unsigned x0 = 2 * x, x1 = (2 * x + 1 < shape->width) ? 2 * x + 1 : 2 * x;
				row_y[x] = (uint8_t)((r0[x0] + r0[x1] + r1[x0] + r1[x1] + 2) >> 2);
				row_c[2 * x] = (uint8_t)((c0[2 * x0] + c0[2 * x1] + c1[2 * x0] +
				                          c1[2 * x1] + 2) >> 2);
				row_c[2 * x + 1] = (uint8_t)((c0[2 * x0 + 1] + c0[2 * x1 + 1] +
				                              c1[2 * x0 + 1] + c1[2 * x1 + 1] + 2) >> 2);
			}
		}
		for (unsigned p = 0; p < 2; p++) {
			MTLTextureDescriptor *part = [d copy];
			part.pixelFormat = p ? MTLPixelFormatRG8Unorm : MTLPixelFormatR8Unorm;
			part.width = hw;
			part.height = hh;
			part.usage = MTLTextureUsageShaderRead;
			planes[p] = [device newTextureWithDescriptor:part];
			[part release];
			if (!planes[p]) break;
			[planes[p] replaceRegion:MTLRegionMake2D(0, 0, hw, hh) mipmapLevel:0
			               withBytes:(p ? dst_c : dst_y) bytesPerRow:(NSUInteger)(p ? hw * 2 : hw)];
		}
		free(dst_y);
		free(dst_c);
		if (!planes[0] || !planes[1]) {
			[planes[0] release];
			return nil;
		}
	}
	for (unsigned p = 0; !yuv444 && p < 2; p++) {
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
