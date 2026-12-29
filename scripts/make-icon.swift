// Draws the app icon. Usage: swift scripts/make-icon.swift OUTPUT.iconset
import AppKit

let folder = URL(fileURLWithPath: CommandLine.arguments[1])
try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
for (points, scale) in [16, 32, 128, 256, 512].flatMap({ [($0, 1), ($0, 2)] }) {
    let size = points * scale
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8, samplesPerPixel: 4,
                                  hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
    NSGraphicsContext.current!.cgContext.scaleBy(x: CGFloat(size) / 1024, y: CGFloat(size) / 1024)
    NSColor(red: 0.09, green: 0.27, blue: 0.25, alpha: 1).setFill()
    NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 185, yRadius: 185).fill()
    NSColor(red: 0.96, green: 0.85, blue: 0.55, alpha: 1).setFill()
    NSBezierPath(ovalIn: NSRect(x: 382, y: 470, width: 260, height: 260)).fill()
    let slot = NSBezierPath()
    slot.move(to: NSPoint(x: 462, y: 540))
    slot.line(to: NSPoint(x: 562, y: 540))
    slot.line(to: NSPoint(x: 612, y: 290))
    slot.line(to: NSPoint(x: 412, y: 290))
    slot.close()
    slot.fill()
    let name = "icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"
    try bitmap.representation(using: .png, properties: [:])!.write(to: folder.appendingPathComponent(name))
}
