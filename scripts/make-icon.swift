// Render the MacHunt scope mark as the standard Mac icon sizes.
import AppKit
import Foundation

guard CommandLine.arguments.count == 2 else {
    FileHandle.standardError.write(Data("Usage: swift scripts/make-icon.swift NEW.iconset\n".utf8))
    exit(2)
}
let output = URL(fileURLWithPath:CommandLine.arguments[1],isDirectory:true)
try FileManager.default.createDirectory(at:output,withIntermediateDirectories:true)
for size in [16,32,128,256,512] {
    for scale in [1,2] {
        let pixels = size * scale
        let rep = NSBitmapImageRep(bitmapDataPlanes:nil,pixelsWide:pixels,pixelsHigh:pixels,bitsPerSample:8,
                                   samplesPerPixel:4,hasAlpha:true,isPlanar:false,colorSpaceName:.deviceRGB,bytesPerRow:0,bitsPerPixel:0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep:rep)
        let context = NSGraphicsContext.current!.cgContext
        context.scaleBy(x:CGFloat(pixels)/1024,y:CGFloat(pixels)/1024)
        let background = NSBezierPath(roundedRect:NSRect(x:86,y:86,width:852,height:852),xRadius:196,yRadius:196)
        NSGradient(starting:NSColor(srgbRed:0.055,green:0.18,blue:0.14,alpha:1),
                   ending:NSColor(srgbRed:0.15,green:0.36,blue:0.25,alpha:1))!.draw(in:background,angle:64)
        let ink = NSColor(srgbRed:0.86,green:0.96,blue:0.78,alpha:1)
        ink.setStroke()
        for radius in [CGFloat(219),153] {
            let ring = NSBezierPath(ovalIn:NSRect(x:482-radius,y:545-radius,width:2*radius,height:2*radius))
            ring.lineWidth = radius == 219 ? 31 : 15
            ring.stroke()
        }
        let handle = NSBezierPath()
        handle.move(to:NSPoint(x:635,y:387)); handle.line(to:NSPoint(x:732,y:288))
        handle.lineWidth = 43; handle.lineCapStyle = .round; handle.stroke()
        NSColor(srgbRed:0.68,green:0.87,blue:0.51,alpha:1).setFill()
        NSBezierPath(ovalIn:NSRect(x:461,y:524,width:42,height:42)).fill()
        NSGraphicsContext.restoreGraphicsState()
        let name = "icon_\(size)x\(size)" + (scale == 2 ? "@2x" : "") + ".png"
        try rep.representation(using:.png,properties:[:])!.write(to:output.appendingPathComponent(name))
    }
}
