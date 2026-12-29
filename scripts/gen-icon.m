#import <Cocoa/Cocoa.h>
#include <math.h>

// Map 64x64 SVG design coordinates (card at [4..60] x [4..60], top-left origin)
// into Cocoa cardRect coordinates (bottom-left origin).
static inline CGPoint MapCardPt(NSRect cardRect, CGFloat vx, CGFloat vy) {
    CGFloat nx = (vx - 4.0) / 56.0;
    CGFloat ny = (vy - 4.0) / 56.0;
    return CGPointMake(NSMinX(cardRect) + nx * cardRect.size.width,
                       NSMaxY(cardRect) - ny * cardRect.size.height);
}

static NSImage *RenderIcon(int pixelSize, BOOL compactMargin) {
    CGFloat s = (CGFloat)pixelSize;
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL
                      pixelsWide:pixelSize
                      pixelsHigh:pixelSize
                   bitsPerSample:8
                 samplesPerPixel:4
                        hasAlpha:YES
                        isPlanar:NO
                  colorSpaceName:NSDeviceRGBColorSpace
                     bytesPerRow:0
                    bitsPerPixel:0];
    rep.size = NSMakeSize(s, s);

    [NSGraphicsContext saveGraphicsState];
    NSGraphicsContext *nsCtx = [NSGraphicsContext graphicsContextWithBitmapImageRep:rep];
    [NSGraphicsContext setCurrentContext:nsCtx];
    CGContextRef ctx = [nsCtx CGContext];
    CGContextSetAllowsAntialiasing(ctx, true);
    CGContextSetShouldAntialias(ctx, true);

    CGColorSpaceRef cs = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);

    // Apple HIG squircle margin for macOS .icns (100/1024); fuller margin for Windows .ico
    CGFloat inset = s * (compactMargin ? 0.0625 : 0.09765625);
    NSRect cardRect = NSMakeRect(inset, inset, s - inset * 2.0, s - inset * 2.0);
    CGFloat radius = cardRect.size.width * 0.238;
    CGFloat unit = cardRect.size.width / 56.0;

    NSBezierPath *cardPath = [NSBezierPath bezierPathWithRoundedRect:cardRect xRadius:radius yRadius:radius];

    // 1. Background card: Royal Indigo (#3730A3) -> Cobalt Blue (#1D4ED8) -> Ocean Sky (#0284C7)
    CGContextSaveGState(ctx);
    [cardPath addClip];

    CGFloat bgComps[] = {
        0x37 / 255.0, 0x30 / 255.0, 0xA3 / 255.0, 1.0,
        0x1D / 255.0, 0x4E / 255.0, 0xD8 / 255.0, 1.0,
        0x02 / 255.0, 0x84 / 255.0, 0xC7 / 255.0, 1.0,
    };
    CGFloat bgLocs[] = {0.0, 0.50, 1.0};
    CGGradientRef bgGrad = CGGradientCreateWithColorComponents(cs, bgComps, bgLocs, 3);
    CGPoint bgStart = CGPointMake(NSMinX(cardRect) + cardRect.size.width * 0.10,
                                  NSMaxY(cardRect) - cardRect.size.height * 0.05);
    CGPoint bgEnd = CGPointMake(NSMinX(cardRect) + cardRect.size.width * 0.90,
                                NSMaxY(cardRect) - cardRect.size.height * 0.95);
    CGContextDrawLinearGradient(ctx, bgGrad, bgStart, bgEnd,
                                kCGGradientDrawsBeforeStartLocation | kCGGradientDrawsAfterEndLocation);
    CGGradientRelease(bgGrad);

    // Subtle top-left violet-sky ambient sheen & bottom-right cyan glow for tactile depth
    CGFloat topGlowComps[] = {
        0x81 / 255.0, 0x8C / 255.0, 0xF8 / 255.0, 0.24,
        0x81 / 255.0, 0x8C / 255.0, 0xF8 / 255.0, 0.0,
    };
    CGFloat glowLocs[] = {0.0, 1.0};
    CGGradientRef topGlow = CGGradientCreateWithColorComponents(cs, topGlowComps, glowLocs, 2);
    CGPoint topGlowCenter = CGPointMake(NSMinX(cardRect) + cardRect.size.width * 0.22,
                                        NSMaxY(cardRect) - cardRect.size.height * 0.16);
    CGContextDrawRadialGradient(ctx, topGlow, topGlowCenter, 0.0,
                                topGlowCenter, cardRect.size.width * 0.68, 0);
    CGGradientRelease(topGlow);

    CGFloat botGlowComps[] = {
        0x38 / 255.0, 0xBD / 255.0, 0xF8 / 255.0, 0.22,
        0x38 / 255.0, 0xBD / 255.0, 0xF8 / 255.0, 0.0,
    };
    CGGradientRef botGlow = CGGradientCreateWithColorComponents(cs, botGlowComps, glowLocs, 2);
    CGPoint botGlowCenter = CGPointMake(NSMinX(cardRect) + cardRect.size.width * 0.84,
                                        NSMinY(cardRect) + cardRect.size.height * 0.16);
    CGContextDrawRadialGradient(ctx, botGlow, botGlowCenter, 0.0,
                                botGlowCenter, cardRect.size.width * 0.65, 0);
    CGGradientRelease(botGlow);

    // 2. Flush inner glass specular rim (clipped cleanly to card silhouette)
    if (pixelSize >= 24) {
        CGFloat rimWidth = MAX(0.8, unit * 1.15);
        NSRect rimRect = NSInsetRect(cardRect, rimWidth * 0.5, rimWidth * 0.5);
        CGFloat rimRadius = MAX(1.0, radius - rimWidth * 0.5);
        NSBezierPath *rimPath = [NSBezierPath bezierPathWithRoundedRect:rimRect xRadius:rimRadius yRadius:rimRadius];
        rimPath.lineWidth = rimWidth;
        CGFloat rimColor[] = {1.0, 1.0, 1.0, 0.24};
        CGColorRef rimCG = CGColorCreate(cs, rimColor);
        [[NSColor colorWithCGColor:rimCG] setStroke];
        [rimPath stroke];
        CGColorRelease(rimCG);
    }

    CGContextRestoreGState(ctx);

    // 3. C6 Outer Portal Arch Ribbon (#FFFFFF -> #BAE6FD vertical gradient stroke)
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

    CGFloat archWidth = MAX(1.45, 5.4 * unit);

    // Soft drop shadow beneath foreground symbols on medium/large sizes
    if (pixelSize >= 32) {
        CGContextSaveGState(ctx);
        CGFloat shCol[] = {0x07 / 255.0, 0x0D / 255.0, 0x26 / 255.0, 0.26};
        CGColorRef shCG = CGColorCreate(cs, shCol);
        CGContextSetShadowWithColor(ctx, CGSizeMake(0.0, -MAX(0.8, 1.4 * unit)), MAX(1.2, 2.6 * unit), shCG);
        CGColorRelease(shCG);
        CGContextAddPath(ctx, archPath);
        CGContextSetLineWidth(ctx, archWidth);
        CGContextSetLineCap(ctx, kCGLineCapRound);
        CGContextSetLineJoin(ctx, kCGLineJoinRound);
        CGFloat dummyStroke[] = {1.0, 1.0, 1.0, 1.0};
        CGColorRef dummyCG = CGColorCreate(cs, dummyStroke);
        CGContextSetStrokeColorWithColor(ctx, dummyCG);
        CGColorRelease(dummyCG);
        CGContextStrokePath(ctx);
        CGContextRestoreGState(ctx);
    }

    CGContextSaveGState(ctx);
    CGContextAddPath(ctx, archPath);
    CGContextSetLineWidth(ctx, archWidth);
    CGContextSetLineCap(ctx, kCGLineCapRound);
    CGContextSetLineJoin(ctx, kCGLineJoinRound);
    CGContextReplacePathWithStrokedPath(ctx);
    CGContextClip(ctx);

    CGFloat archComps[] = {
        1.0, 1.0, 1.0, 1.0,
        0xBA / 255.0, 0xE6 / 255.0, 0xFD / 255.0, 1.0,
    };
    CGFloat archLocs[] = {0.0, 1.0};
    CGGradientRef archGrad = CGGradientCreateWithColorComponents(cs, archComps, archLocs, 2);
    CGPoint archTop = MapCardPt(cardRect, 32.0, 16.5);
    CGPoint archBot = MapCardPt(cardRect, 32.0, 48.0);
    CGContextDrawLinearGradient(ctx, archGrad, archTop, archBot,
                                kCGGradientDrawsBeforeStartLocation | kCGGradientDrawsAfterEndLocation);
    CGGradientRelease(archGrad);
    CGContextRestoreGState(ctx);
    CGPathRelease(archPath);

    // 4. Inner Upward Split-Tunnel Chevron (#7DD3FC)
    CGPoint c0 = MapCardPt(cardRect, 26.2, 38.2);
    CGPoint c1 = MapCardPt(cardRect, 32.0, 32.2);
    CGPoint c2 = MapCardPt(cardRect, 37.8, 38.2);

    CGContextSaveGState(ctx);
    CGContextBeginPath(ctx);
    CGContextMoveToPoint(ctx, c0.x, c0.y);
    CGContextAddLineToPoint(ctx, c1.x, c1.y);
    CGContextAddLineToPoint(ctx, c2.x, c2.y);
    CGContextSetLineWidth(ctx, MAX(1.2, 4.4 * unit));
    CGContextSetLineCap(ctx, kCGLineCapRound);
    CGContextSetLineJoin(ctx, kCGLineJoinRound);
    CGFloat chevCol[] = {0x7D / 255.0, 0xD3 / 255.0, 0xFC / 255.0, 1.0};
    CGColorRef chevCG = CGColorCreate(cs, chevCol);
    CGContextSetStrokeColorWithColor(ctx, chevCG);
    CGColorRelease(chevCG);
    CGContextStrokePath(ctx);
    CGContextRestoreGState(ctx);

    // 5. Luminous Residential Core Beacon (#FFFFFF)
    CGPoint dotPt = MapCardPt(cardRect, 32.0, 44.8);
    CGFloat dotR = MAX(0.95, 2.8 * unit);
    CGContextSaveGState(ctx);
    CGFloat dotCol[] = {1.0, 1.0, 1.0, 1.0};
    CGColorRef dotCG = CGColorCreate(cs, dotCol);
    CGContextSetFillColorWithColor(ctx, dotCG);
    CGColorRelease(dotCG);
    CGContextFillEllipseInRect(ctx, CGRectMake(dotPt.x - dotR, dotPt.y - dotR, dotR * 2.0, dotR * 2.0));
    CGContextRestoreGState(ctx);

    CGColorSpaceRelease(cs);
    [NSGraphicsContext restoreGraphicsState];

    NSImage *img = [[NSImage alloc] initWithSize:NSMakeSize(s, s)];
    [img addRepresentation:rep];
    return img;
}

static void WritePNG(int px, BOOL compactMargin, NSString *outPath) {
    NSImage *img = RenderIcon(px, compactMargin);
    NSBitmapImageRep *rep = (NSBitmapImageRep *)[[img representations] firstObject];
    NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    [png writeToFile:outPath atomically:YES];
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            fprintf(stderr, "Usage: gen-icon <output.icns> | --png-dir <dir>\n");
            return 2;
        }
        NSFileManager *fm = [NSFileManager defaultManager];
        if (argc >= 3 && strcmp(argv[1], "--png-dir") == 0) {
            NSString *outDir = [NSString stringWithUTF8String:argv[2]];
            [fm createDirectoryAtPath:outDir withIntermediateDirectories:YES attributes:nil error:nil];
            int sizes[] = {16, 24, 32, 48, 64, 256};
            for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
                NSString *name = [NSString stringWithFormat:@"icon_%d.png", sizes[i]];
                WritePNG(sizes[i], YES, [outDir stringByAppendingPathComponent:name]);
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
            WritePNG(entries[i].px, NO, outPath);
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
