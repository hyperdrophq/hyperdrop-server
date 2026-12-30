#!/usr/bin/env swift
// Generates Server Management's app icon: a blue server rack (two rack units, each
// with a slat and a status light) with a gear on its lower right corner, on the
// white tile with a hairline edge the extension icons use, rendered as vector art
// at every macOS icon size into an .iconset directory.
//
//   swift servermanagement/macos/make-icon.swift servermanagement/macos/AppIcon.iconset
//   iconutil -c icns -o servermanagement/macos/AppIcon.icns servermanagement/macos/AppIcon.iconset
//
// build.sh and release.sh copy AppIcon.icns into the bundle. The 256 px PNG is
// servermanagement/icon.png, the same image as the website's
// downloads/server-management/icon.png (its icon.webp is that PNG at 112 px).
import AppKit

let outDir = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "AppIcon.iconset")
try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

func srgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> CGColor {
    CGColor(colorSpace: CGColorSpace(name: CGColorSpace.sRGB)!, components: [r, g, b, a])!
}

func hex(_ v: Int) -> CGColor {
    srgb(CGFloat((v >> 16) & 0xff) / 255, CGFloat((v >> 8) & 0xff) / 255, CGFloat(v & 0xff) / 255)
}

/// The glyph's colour: the kind palette's blue (core/judge kind-palette).
let glyph = hex(0x2F86F6)
let white = srgb(1, 1, 1)

/// All geometry lives in a 1024 by 1024 space with the origin at the TOP left, and
/// is re-rendered per size, never downscaled from a bitmap.
func render(px: Int) -> CGImage {
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    let ctx = CGContext(data: nil, width: px, height: px, bitsPerComponent: 8,
                        bytesPerRow: 0, space: cs,
                        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let s = CGFloat(px) / 1024
    ctx.translateBy(x: 0, y: CGFloat(px))
    ctx.scaleBy(x: s, y: -s)
    ctx.setAllowsAntialiasing(true)
    ctx.interpolationQuality = .high
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)

    // The tile: the extension icons' rounded square (inset 12/256 of the canvas,
    // corners 22.5% of the tile) in white, with a hairline edge.
    let inset: CGFloat = 48
    let edge = 1024 - 2 * inset
    let tile = CGRect(x: inset, y: inset, width: edge, height: edge)
    let radius = edge * 0.225
    ctx.addPath(CGPath(roundedRect: tile, cornerWidth: radius, cornerHeight: radius, transform: nil))
    ctx.setFillColor(white)
    ctx.fillPath()
    let hairline = tile.insetBy(dx: 3, dy: 3)
    ctx.addPath(CGPath(roundedRect: hairline, cornerWidth: radius - 3, cornerHeight: radius - 3, transform: nil))
    ctx.setStrokeColor(hex(0xD9D9DE))
    ctx.setLineWidth(6)
    ctx.strokePath()

    // Two rack units: a rounded outline, a slat at the left, a light at the right.
    ctx.setStrokeColor(glyph)
    ctx.setFillColor(glyph)
    for top in [CGFloat(300), CGFloat(480)] {
        let unit = CGRect(x: 280, y: top, width: 420, height: 150)
        ctx.addPath(CGPath(roundedRect: unit, cornerWidth: 42, cornerHeight: 42, transform: nil))
        ctx.setLineWidth(50)
        ctx.strokePath()
        ctx.setLineWidth(40)
        ctx.move(to: CGPoint(x: unit.minX + 70, y: unit.midY))
        ctx.addLine(to: CGPoint(x: unit.minX + 230, y: unit.midY))
        ctx.strokePath()
        ctx.fillEllipse(in: CGRect(x: unit.maxX - 102, y: unit.midY - 24, width: 48, height: 48))
    }

    // The gear: a white disc clears the rack's corner, then eight teeth around a
    // white hub.
    let centre = CGPoint(x: 700, y: 690)
    ctx.setFillColor(white)
    ctx.fillEllipse(in: CGRect(x: centre.x - 150, y: centre.y - 150, width: 300, height: 300))
    let teeth = 8
    let points = teeth * 4
    let gear = CGMutablePath()
    for i in 0..<points {
        let angle = 2 * CGFloat.pi * CGFloat(i) / CGFloat(points) - CGFloat.pi / 2
        let r: CGFloat = (i % 4 < 2) ? 118 : 92
        let p = CGPoint(x: centre.x + r * cos(angle), y: centre.y + r * sin(angle))
        if i == 0 { gear.move(to: p) } else { gear.addLine(to: p) }
    }
    gear.closeSubpath()
    ctx.setFillColor(glyph)
    ctx.setStrokeColor(glyph)
    ctx.setLineWidth(14)
    ctx.addPath(gear)
    ctx.drawPath(using: .fillStroke)
    ctx.setFillColor(white)
    ctx.fillEllipse(in: CGRect(x: centre.x - 40, y: centre.y - 40, width: 80, height: 80))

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
