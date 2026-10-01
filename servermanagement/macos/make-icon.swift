#!/usr/bin/env swift
// Generates Server Management's app icon: a white server-rack glyph (two rack units,
// each with a status light, on a stand) on the same indigo to cyan gradient
// squircle the HyperDrop app icon uses, rendered as vector art at every macOS
// icon size into an .iconset directory.
//
//   swift servermanagement/macos/make-icon.swift servermanagement/macos/AppIcon.iconset
//   iconutil -c icns -o servermanagement/macos/AppIcon.icns servermanagement/macos/AppIcon.iconset
//
// build.sh and release.sh copy AppIcon.icns into the bundle. The 256 px PNG is
// servermanagement/icon.png, the same image as the website's
// downloads/server-management/icon.png.
import AppKit

let outDir = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "AppIcon.iconset")
try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

func srgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> CGColor {
    CGColor(colorSpace: CGColorSpace(name: CGColorSpace.sRGB)!, components: [r, g, b, a])!
}

/// All geometry lives in a 1024 by 1024 space (origin bottom-left) and is re-rendered
/// per size, never downscaled from a bitmap.
func render(px: Int) -> CGImage {
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    let ctx = CGContext(data: nil, width: px, height: px, bitsPerComponent: 8,
                        bytesPerRow: 0, space: cs,
                        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let s = CGFloat(px) / 1024
    ctx.scaleBy(x: s, y: s)
    ctx.setAllowsAntialiasing(true)
    ctx.interpolationQuality = .high

    // Background squircle on Apple's macOS icon grid: an 824 pt tile with 186 pt corners.
    let tile = CGRect(x: 100, y: 100, width: 824, height: 824)
    let squircle = CGPath(roundedRect: tile, cornerWidth: 186, cornerHeight: 186, transform: nil)

    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 26, color: srgb(0, 0, 0, 0.30))
    ctx.addPath(squircle)
    ctx.setFillColor(srgb(0.25, 0.35, 0.85))
    ctx.fillPath()
    ctx.restoreGState()

    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.clip()
    let gradient = CGGradient(colorsSpace: cs,
                              colors: [srgb(0.42, 0.32, 0.95),
                                       srgb(0.30, 0.46, 0.98),
                                       srgb(0.11, 0.68, 0.97)] as CFArray,
                              locations: [0, 0.55, 1])!
    ctx.drawLinearGradient(gradient,
                           start: CGPoint(x: 240, y: 924),
                           end: CGPoint(x: 784, y: 100),
                           options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    let glow = CGGradient(colorsSpace: cs,
                          colors: [srgb(1, 1, 1, 0.16), srgb(1, 1, 1, 0)] as CFArray,
                          locations: [0, 1])!
    ctx.drawRadialGradient(glow, startCenter: CGPoint(x: 330, y: 810), startRadius: 0,
                           endCenter: CGPoint(x: 330, y: 810), endRadius: 620, options: [])
    ctx.restoreGState()

    // Glyph: two rack units stacked, each a rounded outline with a status light at
    // the right and two short slats at the left, on a stand.
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -8), blur: 22, color: srgb(0, 0, 0, 0.22))
    ctx.setStrokeColor(srgb(1, 1, 1))
    ctx.setFillColor(srgb(1, 1, 1))
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)

    let unitWidth: CGFloat = 400
    let unitHeight: CGFloat = 150
    let left: CGFloat = 512 - unitWidth / 2
    for bottom in [CGFloat(524), CGFloat(344)] {
        let unit = CGRect(x: left, y: bottom, width: unitWidth, height: unitHeight)
        ctx.addPath(CGPath(roundedRect: unit, cornerWidth: 34, cornerHeight: 34, transform: nil))
        ctx.setLineWidth(52)
        ctx.strokePath()

        // The status light.
        let light = CGRect(x: unit.maxX - 118, y: unit.midY - 26, width: 52, height: 52)
        ctx.fillEllipse(in: light)

        // Two slats.
        ctx.setLineWidth(34)
        for dy in [CGFloat(-30), CGFloat(30)] {
            ctx.move(to: CGPoint(x: unit.minX + 66, y: unit.midY + dy))
            ctx.addLine(to: CGPoint(x: unit.minX + 200, y: unit.midY + dy))
        }
        ctx.strokePath()
    }

    // The stand: a short post and a wide foot.
    ctx.setLineWidth(52)
    ctx.move(to: CGPoint(x: 512, y: 344))
    ctx.addLine(to: CGPoint(x: 512, y: 266))
    ctx.move(to: CGPoint(x: 392, y: 240))
    ctx.addLine(to: CGPoint(x: 632, y: 240))
    ctx.strokePath()
    ctx.restoreGState()

    return ctx.makeImage()!
}

func writePNG(_ image: CGImage, to url: URL) throws {
    let rep = NSBitmapImageRep(cgImage: image)
    rep.size = NSSize(width: image.width, height: image.height)
    guard let data = rep.representation(using: .png, properties: [:]) else {
        fatalError("PNG encode failed for \(url.lastPathComponent)")
    }
    try data.write(to: url)
}

// The .iconset naming iconutil expects: each point size at 1x and 2x.
for pt in [16, 32, 128, 256, 512] {
    try writePNG(render(px: pt), to: outDir.appendingPathComponent("icon_\(pt)x\(pt).png"))
    try writePNG(render(px: pt * 2), to: outDir.appendingPathComponent("icon_\(pt)x\(pt)@2x.png"))
}
print("wrote iconset to \(outDir.path)")
