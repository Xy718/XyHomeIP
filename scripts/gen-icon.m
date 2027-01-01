#import <Cocoa/Cocoa.h>
#include <math.h>

// Build Apple's G2 continuous-curvature squircle (3-cubic-Bezier corner profile)
// in standard Cocoa coordinates (bottom-left origin).
static CGPathRef CreateAppleSquirclePath(CGRect rect, CGFloat nominalRadius) {
    CGFloat x0 = CGRectGetMinX(rect);
    CGFloat y0 = CGRectGetMinY(rect);
    CGFloat x1 = CGRectGetMaxX(rect);
    CGFloat y1 = CGRectGetMaxY(rect);
    CGFloat maxHalf = 0.5 * MIN(rect.size.width, rect.size.height);

    CGFloat r = nominalRadius;
    const CGFloat kP = 1.52866483;
    if (r * kP > maxHalf) {
        r = maxHalf / kP;
    }

    const CGFloat p   = 1.52866483 * r;
    const CGFloat c1  = 1.08849296 * r;
    const CGFloat c2  = 0.86840694 * r;
    const CGFloat p1x = 0.07491139 * r;
    const CGFloat p1y = 0.63149379 * r;
    const CGFloat a1  = 0.16905956 * r;
    const CGFloat a2  = 0.37282383 * r;

    CGMutablePathRef path = CGPathCreateMutable();

    // Start on left straight edge near top-left corner (x0, y1), moving clockwise
    CGPathMoveToPoint(path, NULL, x0, y1 - p);

    // Top-left corner around (x0, y1) -> (x0 + p, y1)
    CGPathAddCurveToPoint(path, NULL, x0,       y1 - c1,  x0,       y1 - c2,  x0 + p1x, y1 - p1y);
    CGPathAddCurveToPoint(path, NULL, x0 + a1,  y1 - a2,  x0 + a2,  y1 - a1,  x0 + p1y, y1 - p1x);
    CGPathAddCurveToPoint(path, NULL, x0 + c2,  y1,       x0 + c1,  y1,       x0 + p,   y1);

    // Top straight edge -> top-right corner around (x1, y1) -> (x1, y1 - p)
    CGPathAddLineToPoint(path, NULL, x1 - p, y1);
    CGPathAddCurveToPoint(path, NULL, x1 - c1,  y1,       x1 - c2,  y1,       x1 - p1y, y1 - p1x);
    CGPathAddCurveToPoint(path, NULL, x1 - a2,  y1 - a1,  x1 - a1,  y1 - a2,  x1 - p1x, y1 - p1y);
    CGPathAddCurveToPoint(path, NULL, x1,       y1 - c2,  x1,       y1 - c1,  x1,       y1 - p);

    // Right straight edge -> bottom-right corner around (x1, y0) -> (x1 - p, y0)
    CGPathAddLineToPoint(path, NULL, x1, y0 + p);
    CGPathAddCurveToPoint(path, NULL, x1,       y0 + c1,  x1,       y0 + c2,  x1 - p1x, y0 + p1y);
    CGPathAddCurveToPoint(path, NULL, x1 - a1,  y0 + a2,  x1 - a2,  y0 + a1,  x1 - p1y, y0 + p1x);
    CGPathAddCurveToPoint(path, NULL, x1 - c2,  y0,       x1 - c1,  y0,       x1 - p,   y0);

    // Bottom straight edge -> bottom-left corner around (x0, y0) -> (x0, y0 + p)
    CGPathAddLineToPoint(path, NULL, x0 + p, y0);
    CGPathAddCurveToPoint(path, NULL, x0 + c1,  y0,       x0 + c2,  y0,       x0 + p1y, y0 + p1x);
    CGPathAddCurveToPoint(path, NULL, x0 + a2,  y0 + a1,  x0 + a1,  y0 + a2,  x0 + p1x, y0 + p1y);
    CGPathAddCurveToPoint(path, NULL, x0,       y0 + c2,  x0,       y0 + c1,  x0,       y0 + p);

    CGPathCloseSubpath(path);
    return path;
}

// Map 64x64 SVG design coordinates (card at [4..60] x [4..60], top-left origin)
// into Cocoa cardRect coordinates (bottom-left origin).
static inline CGPoint MapCardPt(CGRect cardRect, CGFloat vx, CGFloat vy) {
    CGFloat nx = (vx - 4.0) / 56.0;
    CGFloat ny = (vy - 4.0) / 56.0;
    return CGPointMake(CGRectGetMinX(cardRect) + nx * cardRect.size.width,
                       CGRectGetMaxY(cardRect) - ny * cardRect.size.height);
}

// Render solid card artwork (overscanned background + C6 mark) clipped via alpha mask
// at supersampled resolution `ssPx` for razor-sharp, halo-free edges.
static CGImageRef CreateCardArtworkImage(int ssPx, CGRect cardRect, CGPathRef squirclePath, CGColorSpaceRef cs) {
    CGContextRef cardCtx = CGBitmapContextCreate(NULL, ssPx, ssPx, 8, ssPx * 4, cs,
                                                 (CGBitmapInfo)kCGImageAlphaPremultipliedLast);
    CGContextSetAllowsAntialiasing(cardCtx, true);
    CGContextSetShouldAntialias(cardCtx, true);

    CGFloat unit = cardRect.size.width / 56.0;
    CGRect overscanRect = CGRectInset(cardRect, -MAX(4.0, unit * 2.0), -MAX(4.0, unit * 2.0));

    // 1. Overscanned background gradient: Royal Indigo (#3730A3) -> Cobalt (#1D4ED8) -> Ocean Sky (#0284C7)
    CGContextSaveGState(cardCtx);
    CGContextClipToRect(cardCtx, overscanRect);

    CGFloat bgComps[] = {
        0x37 / 255.0, 0x30 / 255.0, 0xA3 / 255.0, 1.0,
        0x1D / 255.0, 0x4E / 255.0, 0xD8 / 255.0, 1.0,
        0x02 / 255.0, 0x84 / 255.0, 0xC7 / 255.0, 1.0,
    };
    CGFloat bgLocs[] = {0.0, 0.50, 1.0};
    CGGradientRef bgGrad = CGGradientCreateWithColorComponents(cs, bgComps, bgLocs, 3);
    CGPoint bgStart = CGPointMake(CGRectGetMinX(cardRect) + cardRect.size.width * 0.10,
                                  CGRectGetMaxY(cardRect) - cardRect.size.height * 0.05);
    CGPoint bgEnd = CGPointMake(CGRectGetMinX(cardRect) + cardRect.size.width * 0.90,
                                CGRectGetMaxY(cardRect) - cardRect.size.height * 0.95);
    CGContextDrawLinearGradient(cardCtx, bgGrad, bgStart, bgEnd,
                                kCGGradientDrawsBeforeStartLocation | kCGGradientDrawsAfterEndLocation);
    CGGradientRelease(bgGrad);

    // Soft interior ambient glows (strictly hue-matched, zero chalky edge border)
    CGFloat topGlowComps[] = {
        0x63 / 255.0, 0x66 / 255.0, 0xF1 / 255.0, 0.22,
        0x63 / 255.0, 0x66 / 255.0, 0xF1 / 255.0, 0.0,
    };
    CGFloat glowLocs[] = {0.0, 1.0};
    CGGradientRef topGlow = CGGradientCreateWithColorComponents(cs, topGlowComps, glowLocs, 2);
    CGPoint topGlowCenter = CGPointMake(CGRectGetMinX(cardRect) + cardRect.size.width * 0.24,
                                        CGRectGetMaxY(cardRect) - cardRect.size.height * 0.18);
    CGContextDrawRadialGradient(cardCtx, topGlow, topGlowCenter, 0.0,
                                topGlowCenter, cardRect.size.width * 0.62, 0);
    CGGradientRelease(topGlow);

    CGFloat botGlowComps[] = {
        0x38 / 255.0, 0xBD / 255.0, 0xF8 / 255.0, 0.20,
        0x38 / 255.0, 0xBD / 255.0, 0xF8 / 255.0, 0.0,
    };
    CGGradientRef botGlow = CGGradientCreateWithColorComponents(cs, botGlowComps, glowLocs, 2);
    CGPoint botGlowCenter = CGPointMake(CGRectGetMinX(cardRect) + cardRect.size.width * 0.82,
                                        CGRectGetMinY(cardRect) + cardRect.size.height * 0.18);
    CGContextDrawRadialGradient(cardCtx, botGlow, botGlowCenter, 0.0,
                                botGlowCenter, cardRect.size.width * 0.60, 0);
    CGGradientRelease(botGlow);
    CGContextRestoreGState(cardCtx);

    // 2. C6 Outer Portal Arch Ribbon (#FFFFFF -> #BAE6FD vertical gradient stroke)
    CGPoint p0 = MapCardPt(cardRect, 19.5, 45.2);
    CGPoint p1 = MapCardPt(cardRect, 19.5, 30.4);
    CGPoint p2 = MapCardPt(cardRect, 32.0, 18.6);
    CGPoint p3 = MapCardPt(cardRect, 44.5, 30.4);
    CGPoint p4 = MapCardPt(cardRect, 44.5, 45.2);

    CGMutablePathRef archPath = CGPathCreateMutable();
    CGPathMoveToPoint(archPath, NULL, p0.x, p0.y);
    CGPathAddArcToPoint(archPath, NULL, p1.x, p1.y, p2.x, p2.y, 5.6 * unit);
    CGPathAddArcToPoint(archPath, NULL, p2.x, p2.y, p3.x, p3.y, 3.0 * unit);
    CGPathAddArcToPoint(archPath, NULL, p3.x, p3.y, p4.x, p4.y, 5.6 * unit);
    CGPathAddLineToPoint(archPath, NULL, p4.x, p4.y);

    CGFloat archWidth = MAX(5.4 * unit, 5.5);

    if (ssPx >= 128) {
        CGContextSaveGState(cardCtx);
        CGFloat shCol[] = {0x07 / 255.0, 0x0D / 255.0, 0x26 / 255.0, 0.25};
        CGColorRef shCG = CGColorCreate(cs, shCol);
        CGContextSetShadowWithColor(cardCtx, CGSizeMake(0.0, -1.4 * unit), 2.6 * unit, shCG);
        CGColorRelease(shCG);
        CGContextAddPath(cardCtx, archPath);
        CGContextSetLineWidth(cardCtx, archWidth);
        CGContextSetLineCap(cardCtx, kCGLineCapRound);
        CGContextSetLineJoin(cardCtx, kCGLineJoinRound);
        CGContextSetRGBStrokeColor(cardCtx, 1.0, 1.0, 1.0, 1.0);
        CGContextStrokePath(cardCtx);
        CGContextRestoreGState(cardCtx);
    }

    CGContextSaveGState(cardCtx);
    CGContextAddPath(cardCtx, archPath);
    CGContextSetLineWidth(cardCtx, archWidth);
    CGContextSetLineCap(cardCtx, kCGLineCapRound);
    CGContextSetLineJoin(cardCtx, kCGLineJoinRound);
    CGContextReplacePathWithStrokedPath(cardCtx);
    CGContextClip(cardCtx);

    CGFloat archComps[] = {
        1.0, 1.0, 1.0, 1.0,
        0xBA / 255.0, 0xE6 / 255.0, 0xFD / 255.0, 1.0,
    };
    CGFloat archLocs[] = {0.0, 1.0};
    CGGradientRef archGrad = CGGradientCreateWithColorComponents(cs, archComps, archLocs, 2);
    CGPoint archTop = MapCardPt(cardRect, 32.0, 16.5);
    CGPoint archBot = MapCardPt(cardRect, 32.0, 48.0);
    CGContextDrawLinearGradient(cardCtx, archGrad, archTop, archBot,
                                kCGGradientDrawsBeforeStartLocation | kCGGradientDrawsAfterEndLocation);
    CGGradientRelease(archGrad);
    CGContextRestoreGState(cardCtx);
    CGPathRelease(archPath);

    // 3. Inner Upward Split-Tunnel Chevron (#7DD3FC)
    CGPoint c0 = MapCardPt(cardRect, 26.2, 38.2);
    CGPoint c1 = MapCardPt(cardRect, 32.0, 32.2);
    CGPoint c2 = MapCardPt(cardRect, 37.8, 38.2);

    CGContextSaveGState(cardCtx);
    CGContextBeginPath(cardCtx);
    CGContextMoveToPoint(cardCtx, c0.x, c0.y);
    CGContextAddLineToPoint(cardCtx, c1.x, c1.y);
    CGContextAddLineToPoint(cardCtx, c2.x, c2.y);
    CGContextSetLineWidth(cardCtx, MAX(4.4 * unit, 4.6));
    CGContextSetLineCap(cardCtx, kCGLineCapRound);
    CGContextSetLineJoin(cardCtx, kCGLineJoinRound);
    CGContextSetRGBStrokeColor(cardCtx, 0x7D / 255.0, 0xD3 / 255.0, 0xFC / 255.0, 1.0);
    CGContextStrokePath(cardCtx);
    CGContextRestoreGState(cardCtx);

    // 4. Luminous Residential Core Beacon (#FFFFFF)
    CGPoint dotPt = MapCardPt(cardRect, 32.0, 44.8);
    CGFloat dotR = MAX(2.8 * unit, 3.6);
    CGContextSaveGState(cardCtx);
    CGContextSetRGBFillColor(cardCtx, 1.0, 1.0, 1.0, 1.0);
    CGContextFillEllipseInRect(cardCtx, CGRectMake(dotPt.x - dotR, dotPt.y - dotR, dotR * 2.0, dotR * 2.0));
    CGContextRestoreGState(cardCtx);

    // 5. Cut exact Apple G2 continuous-curvature squircle silhouette via DestinationIn alpha mask
    CGContextRef maskCtx = CGBitmapContextCreate(NULL, ssPx, ssPx, 8, ssPx * 4, cs,
                                                 (CGBitmapInfo)kCGImageAlphaPremultipliedLast);
    CGContextSetAllowsAntialiasing(maskCtx, true);
    CGContextSetShouldAntialias(maskCtx, true);
    CGContextAddPath(maskCtx, squirclePath);
    CGContextSetRGBFillColor(maskCtx, 1.0, 1.0, 1.0, 1.0);
    CGContextFillPath(maskCtx);
    CGImageRef maskImg = CGBitmapContextCreateImage(maskCtx);
    CGContextRelease(maskCtx);

    CGContextSaveGState(cardCtx);
    CGContextSetBlendMode(cardCtx, kCGBlendModeDestinationIn);
    CGContextDrawImage(cardCtx, CGRectMake(0, 0, ssPx, ssPx), maskImg);
    CGContextRestoreGState(cardCtx);
    CGImageRelease(maskImg);

    CGImageRef result = CGBitmapContextCreateImage(cardCtx);
    CGContextRelease(cardCtx);
    return result;
}

static void WritePNG(int pixelSize, BOOL compactMargin, BOOL fullBleedOpaque, NSString *outPath) {
    // 4x supersampling (2x for 1024px -> 2048px) eliminates subpixel stair-stepping
    int ss = (pixelSize >= 1024) ? 2 : 4;
    int ssPx = pixelSize * ss;

    CGRect cardRectSS;
    CGPathRef squircleSS;
    if (fullBleedOpaque) {
        cardRectSS = CGRectMake(0, 0, ssPx, ssPx);
        squircleSS = CGPathCreateWithRect(cardRectSS, NULL);
    } else {
        // Snap straight edges to exact 1x integer pixel grid across all sizes (16..1024)
        CGFloat rawInset = (CGFloat)pixelSize * (compactMargin ? 0.0625 : 0.09765625);
        CGFloat inset1x = MAX(1.0, round(rawInset));
        CGFloat cardSize1x = (CGFloat)pixelSize - inset1x * 2.0;
        cardRectSS = CGRectMake(inset1x * ss, inset1x * ss, cardSize1x * ss, cardSize1x * ss);
        CGFloat nominalRadiusSS = cardRectSS.size.width * 0.225;
        squircleSS = CreateAppleSquirclePath(cardRectSS, nominalRadiusSS);
    }

    CGColorSpaceRef cs = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);

    // Master supersampled canvas (holds Apple HIG subtle exterior drop shadow + clean card)
    CGContextRef masterSS = CGBitmapContextCreate(NULL, ssPx, ssPx, 8, ssPx * 4, cs,
                                                  (CGBitmapInfo)kCGImageAlphaPremultipliedLast);
    CGContextSetAllowsAntialiasing(masterSS, true);
    CGContextSetShouldAntialias(masterSS, true);

    // Pure clean canvas: no white rim border and no baked dark halo (macOS Dock/Finder
    // renders system drop shadows dynamically from the clean alpha silhouette).
    CGImageRef cardImgSS = CreateCardArtworkImage(ssPx, cardRectSS, squircleSS, cs);
    CGContextDrawImage(masterSS, CGRectMake(0, 0, ssPx, ssPx), cardImgSS);
    CGImageRelease(cardImgSS);
    CGPathRelease(squircleSS);

    // Exact ss x ss box-area downsample (zero bicubic ringing, 100% crisp integer straight edges)
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL
                      pixelsWide:pixelSize
                      pixelsHigh:pixelSize
                   bitsPerSample:8
                 samplesPerPixel:4
                        hasAlpha:YES
                        isPlanar:NO
                  colorSpaceName:NSDeviceRGBColorSpace
                    bitmapFormat:0
                     bytesPerRow:pixelSize * 4
                    bitsPerPixel:32];
    rep.size = NSMakeSize(pixelSize, pixelSize);

    const uint8_t *srcData = (const uint8_t *)CGBitmapContextGetData(masterSS);
    uint8_t *dstData = [rep bitmapData];
    const int samples = ss * ss;
    const int halfSamples = samples / 2;

    for (int y = 0; y < pixelSize; y++) {
        for (int x = 0; x < pixelSize; x++) {
            int sumR = 0, sumG = 0, sumB = 0, sumA = 0;
            for (int dy = 0; dy < ss; dy++) {
                const uint8_t *row = srcData + ((y * ss + dy) * ssPx + (x * ss)) * 4;
                for (int dx = 0; dx < ss; dx++) {
                    sumR += row[dx * 4 + 0];
                    sumG += row[dx * 4 + 1];
                    sumB += row[dx * 4 + 2];
                    sumA += row[dx * 4 + 3];
                }
            }
            uint8_t *dstPx = dstData + (y * pixelSize + x) * 4;
            dstPx[0] = (uint8_t)((sumR + halfSamples) / samples);
            dstPx[1] = (uint8_t)((sumG + halfSamples) / samples);
            dstPx[2] = (uint8_t)((sumB + halfSamples) / samples);
            dstPx[3] = (uint8_t)((sumA + halfSamples) / samples);
        }
    }

    CGContextRelease(masterSS);
    CGColorSpaceRelease(cs);

    NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    [png writeToFile:outPath atomically:YES];
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            fprintf(stderr, "Usage: gen-icon <output.icns> | --png-dir <dir> | --ios-dir <dir>\n");
            return 2;
        }
        NSFileManager *fm = [NSFileManager defaultManager];
        if (argc >= 3 && strcmp(argv[1], "--png-dir") == 0) {
            NSString *outDir = [NSString stringWithUTF8String:argv[2]];
            [fm createDirectoryAtPath:outDir withIntermediateDirectories:YES attributes:nil error:nil];
            int sizes[] = {16, 24, 32, 48, 64, 256};
            for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
                NSString *name = [NSString stringWithFormat:@"icon_%d.png", sizes[i]];
                WritePNG(sizes[i], YES, NO, [outDir stringByAppendingPathComponent:name]);
            }
            return 0;
        }
        if (argc >= 3 && strcmp(argv[1], "--ios-dir") == 0) {
            NSString *outDir = [NSString stringWithUTF8String:argv[2]];
            [fm createDirectoryAtPath:outDir withIntermediateDirectories:YES attributes:nil error:nil];
            struct { const char *name; int px; } iosEntries[] = {
                {"AppIcon60x60@2x.png", 120},
                {"AppIcon60x60@3x.png", 180},
                {"AppIcon76x76@2x.png", 152},
                {"AppIcon83.5x83.5@2x.png", 167},
                {"AppIcon1024x1024.png", 1024},
            };
            for (size_t i = 0; i < sizeof(iosEntries) / sizeof(iosEntries[0]); i++) {
                NSString *name = [NSString stringWithUTF8String:iosEntries[i].name];
                WritePNG(iosEntries[i].px, NO, YES, [outDir stringByAppendingPathComponent:name]);
            }
            return 0;
        }

        NSString *outputICNS = [NSString stringWithUTF8String:argv[1]];
        NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
                             [NSString stringWithFormat:@"xyhomeip-icon-%d.iconset", getpid()]];
        [fm removeItemAtPath:tmpRoot error:nil];
        [fm createDirectoryAtPath:tmpRoot withIntermediateDirectories:YES attributes:nil error:nil];

        struct { const char *name; int px; } entries[] = {
            {"icon_16x16.png", 16},
            {"icon_16x16@2x.png", 32},
            {"icon_32x32.png", 32},
            {"icon_32x32@2x.png", 64},
            {"icon_128x128.png", 128},
            {"icon_128x128@2x.png", 256},
            {"icon_256x256.png", 256},
            {"icon_256x256@2x.png", 512},
            {"icon_512x512.png", 512},
            {"icon_512x512@2x.png", 1024},
        };

        for (size_t i = 0; i < sizeof(entries) / sizeof(entries[0]); i++) {
            NSString *outPath = [tmpRoot stringByAppendingPathComponent:[NSString stringWithUTF8String:entries[i].name]];
            WritePNG(entries[i].px, NO, NO, outPath);
        }

        NSTask *task = [[NSTask alloc] init];
        task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/iconutil"];
        task.arguments = @[@"-c", @"icns", tmpRoot, @"-o", outputICNS];
        [task launchAndReturnError:nil];
        [task waitUntilExit];
        [fm removeItemAtPath:tmpRoot error:nil];
        return task.terminationStatus;
    }
}
