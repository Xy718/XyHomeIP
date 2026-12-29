#import <Cocoa/Cocoa.h>
#include <math.h>

static NSBezierPath *BuildRoundedHexagonPath(CGFloat cx, CGFloat cy, CGFloat radius, CGFloat cornerFrac) {
    NSPoint pts[6];
    for (int i = 0; i < 6; i++) {
        CGFloat ang = (M_PI / 2.0) - (CGFloat)i * (M_PI / 3.0);
        pts[i] = NSMakePoint(cx + radius * cos(ang), cy + radius * sin(ang));
    }
    NSBezierPath *path = [NSBezierPath bezierPath];
    for (int i = 0; i < 6; i++) {
        NSPoint prev = pts[(i + 5) % 6];
        NSPoint curr = pts[i];
        NSPoint next = pts[(i + 1) % 6];

        NSPoint p1 = NSMakePoint(curr.x + (prev.x - curr.x) * cornerFrac,
                                 curr.y + (prev.y - curr.y) * cornerFrac);
        NSPoint p2 = NSMakePoint(curr.x + (next.x - curr.x) * cornerFrac,
                                 curr.y + (next.y - curr.y) * cornerFrac);
        if (i == 0) {
            [path moveToPoint:p1];
        } else {
            [path lineToPoint:p1];
        }
        [path curveToPoint:p2 controlPoint1:curr controlPoint2:curr];
    }
    [path closePath];
    return path;
}

static NSImage *RenderIcon(int pixelSize) {
    NSImage *img = [[NSImage alloc] initWithSize:NSMakeSize(pixelSize, pixelSize)];
    [img lockFocus];

    CGFloat s = (CGFloat)pixelSize;
    CGContextRef ctx = [[NSGraphicsContext currentContext] CGContext];
    CGContextSetAllowsAntialiasing(ctx, true);
    CGContextSetShouldAntialias(ctx, true);

    CGFloat inset = s * 0.097;
    NSRect cardRect = NSMakeRect(inset, inset, s - inset * 2.0, s - inset * 2.0);
    CGFloat radius = cardRect.size.width * 0.225;
    NSBezierPath *cardPath = [NSBezierPath bezierPathWithRoundedRect:cardRect xRadius:radius yRadius:radius];

    CGContextSaveGState(ctx);
    [cardPath addClip];

    // Deep sapphire-indigo background card gradient
    NSGradient *bgGrad = [[NSGradient alloc] initWithColors:@[
        [NSColor colorWithCalibratedRed:0.065 green:0.110 blue:0.265 alpha:1.0],
        [NSColor colorWithCalibratedRed:0.032 green:0.052 blue:0.135 alpha:1.0]
    ]];
    [bgGrad drawInRect:cardRect angle:-62.0];

    // Electric sky-cyan top-right aura
    NSPoint cyanCenter = NSMakePoint(NSMaxX(cardRect) - cardRect.size.width * 0.20,
                                     NSMaxY(cardRect) - cardRect.size.height * 0.18);
    NSGradient *cyanAura = [[NSGradient alloc] initWithColors:@[
        [NSColor colorWithCalibratedRed:0.22 green:0.74 blue:0.97 alpha:0.40],
        [NSColor colorWithCalibratedRed:0.22 green:0.74 blue:0.97 alpha:0.0]
    ]];
    [cyanAura drawFromCenter:cyanCenter radius:0.0 toCenter:cyanCenter radius:cardRect.size.width * 0.78 options:0];

    // Indigo-violet bottom-left counter-glow
    NSPoint indigoCenter = NSMakePoint(NSMinX(cardRect) + cardRect.size.width * 0.18,
                                       NSMinY(cardRect) + cardRect.size.height * 0.18);
    NSGradient *indigoAura = [[NSGradient alloc] initWithColors:@[
        [NSColor colorWithCalibratedRed:0.39 green:0.40 blue:0.95 alpha:0.30],
        [NSColor colorWithCalibratedRed:0.39 green:0.40 blue:0.95 alpha:0.0]
    ]];
    [indigoAura drawFromCenter:indigoCenter radius:0.0 toCenter:indigoCenter radius:cardRect.size.width * 0.70 options:0];

    CGContextRestoreGState(ctx);

    // Subtle glass specular rim
    CGFloat rimDx = MAX(0.75, s * 0.002);
    NSBezierPath *rimPath = [NSBezierPath bezierPathWithRoundedRect:NSInsetRect(cardRect, rimDx, rimDx)
                                                            xRadius:radius
                                                            yRadius:radius];
    rimPath.lineWidth = MAX(1.0, s * 0.003);
    [[NSColor colorWithCalibratedRed:0.65 green:0.85 blue:1.0 alpha:0.22] setStroke];
    [rimPath stroke];

    CGFloat cx = s * 0.5;
    CGFloat cy = s * 0.5;
    CGFloat u = cardRect.size.width;

    // Outer rounded hexagonal routing prism
    NSBezierPath *hexPath = BuildRoundedHexagonPath(cx, cy, u * 0.315, 0.18);
    [[NSColor colorWithCalibratedRed:0.22 green:0.74 blue:0.97 alpha:0.13] setFill];
    [hexPath fill];
    hexPath.lineWidth = MAX(1.4, u * 0.046);
    hexPath.lineJoinStyle = NSLineJoinStyleRound;
    hexPath.lineCapStyle = NSLineCapStyleRound;
    [[NSColor colorWithCalibratedRed:0.96 green:0.98 blue:1.0 alpha:0.95] setStroke];
    [hexPath stroke];

    // Inner X-routing cross vectors in electric sky-cyan
    CGFloat dx = u * 0.130;
    CGFloat dy = u * 0.130;
    NSBezierPath *xRoutes = [NSBezierPath bezierPath];
    [xRoutes moveToPoint:NSMakePoint(cx - dx, cy + dy)];
    [xRoutes lineToPoint:NSMakePoint(cx + dx, cy - dy)];
    [xRoutes moveToPoint:NSMakePoint(cx + dx, cy + dy)];
    [xRoutes lineToPoint:NSMakePoint(cx - dx, cy - dy)];
    xRoutes.lineWidth = MAX(1.3, u * 0.046);
    xRoutes.lineCapStyle = NSLineCapStyleRound;
    xRoutes.lineJoinStyle = NSLineJoinStyleRound;
    [[NSColor colorWithCalibratedRed:0.24 green:0.78 blue:0.99 alpha:1.0] setStroke];
    [xRoutes stroke];

    // Luminous central routing nexus hub (dark separation ring + bright white core)
    CGFloat haloR = MAX(1.6, u * 0.070);
    NSBezierPath *halo = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - haloR, cy - haloR, haloR * 2.0, haloR * 2.0)];
    [[NSColor colorWithCalibratedRed:0.06 green:0.11 blue:0.25 alpha:0.95] setFill];
    [halo fill];

    CGFloat coreR = MAX(1.1, u * 0.046);
    NSBezierPath *core = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(cx - coreR, cy - coreR, coreR * 2.0, coreR * 2.0)];
    [[NSColor colorWithCalibratedWhite:1.0 alpha:0.98] setFill];
    [core fill];

    [img unlockFocus];
    return img;
}

static void WritePNG(int px, NSString *outPath) {
    NSImage *img = RenderIcon(px);
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL
                      pixelsWide:px
                      pixelsHigh:px
                   bitsPerSample:8
                 samplesPerPixel:4
                        hasAlpha:YES
                        isPlanar:NO
                  colorSpaceName:NSCalibratedRGBColorSpace
                     bytesPerRow:0
                    bitsPerPixel:0];
    rep.size = NSMakeSize(px, px);
    [NSGraphicsContext saveGraphicsState];
    [NSGraphicsContext setCurrentContext:[NSGraphicsContext graphicsContextWithBitmapImageRep:rep]];
    [img drawInRect:NSMakeRect(0, 0, px, px) fromRect:NSZeroRect operation:NSCompositingOperationCopy fraction:1.0];
    [NSGraphicsContext restoreGraphicsState];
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
                WritePNG(sizes[i], [outDir stringByAppendingPathComponent:name]);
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
            WritePNG(entries[i].px, outPath);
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
