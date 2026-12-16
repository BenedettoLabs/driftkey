// Joins the recorded walkthrough (work/manifest.json from record.py) and the music into an MP4.
// Usage: render2 <work dir> <output.mp4>
import AVFoundation
import CoreGraphics
import Foundation
import ImageIO

struct Frame: Decodable { var f: String; var t: Double }
struct Item: Decodable { var kind: String; var file: String?; var frames: [Frame]?; var dur: Double }
let work = CommandLine.arguments[1]
let outPath = CommandLine.arguments[2]
let items = try JSONDecoder().decode([Item].self, from: Data(contentsOf: URL(fileURLWithPath: work + "/manifest.json")))
let fade = 0.4
var starts: [Double] = []
var t0 = 0.0
for it in items { starts.append(t0); t0 += it.dur - fade }
let total = starts.last! + items.last!.dur

func load(_ path: String) -> CGImage {
    let src = CGImageSourceCreateWithURL(URL(fileURLWithPath: path) as CFURL, nil)!
    return CGImageSourceCreateImageAtIndex(src, 0, nil)!
}
var cachePath = ""
var cacheImg: CGImage?
func get(_ path: String) -> CGImage {
    if path == cachePath, let c = cacheImg { return c }
    let i = load(path); cachePath = path; cacheImg = i; return i
}
var cardCache: [String: CGImage] = [:]
func image(_ it: Item, _ u: Double) -> CGImage {
    if it.kind == "card" {
        let p = it.file!
        if let c = cardCache[p] { return c }
        let i = load(p); cardCache[p] = i; return i
    }
    let fr = it.frames!
    var idx = 0
    var lo = 0, hi = fr.count - 1
    while lo <= hi { let m = (lo + hi) / 2; if fr[m].t <= u { idx = m; lo = m + 1 } else { hi = m - 1 } }
    return get(fr[idx].f)
}

let W = 1920, H = 1080, FPS = 30
let out = URL(fileURLWithPath: work + "/silent2.mp4")
try? FileManager.default.removeItem(at: out)
let wr = try AVAssetWriter(outputURL: out, fileType: .mp4)
let inp = AVAssetWriterInput(mediaType: .video, outputSettings: [AVVideoCodecKey: AVVideoCodecType.h264, AVVideoWidthKey: W, AVVideoHeightKey: H, AVVideoCompressionPropertiesKey: [AVVideoAverageBitRateKey: 6_000_000]])
let ad = AVAssetWriterInputPixelBufferAdaptor(assetWriterInput: inp, sourcePixelBufferAttributes: [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA, kCVPixelBufferWidthKey as String: W, kCVPixelBufferHeightKey as String: H])
wr.add(inp); wr.startWriting(); wr.startSession(atSourceTime: .zero)

let frames = Int(total * Double(FPS))
for f in 0..<frames {
    let t = Double(f) / Double(FPS)
    while !inp.isReadyForMoreMediaData { Thread.sleep(forTimeInterval: 0.005) }
    var pb: CVPixelBuffer?
    CVPixelBufferPoolCreatePixelBuffer(nil, ad.pixelBufferPool!, &pb)
    CVPixelBufferLockBaseAddress(pb!, [])
    let ctx = CGContext(data: CVPixelBufferGetBaseAddress(pb!), width: W, height: H, bitsPerComponent: 8, bytesPerRow: CVPixelBufferGetBytesPerRow(pb!), space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue)!
    ctx.setFillColor(CGColor(red: 0.05, green: 0.07, blue: 0.13, alpha: 1)); ctx.fill(CGRect(x: 0, y: 0, width: W, height: H))
    for (i, it) in items.enumerated() where t >= starts[i] && t < starts[i] + it.dur {
        let u = t - starts[i]
        var a = 1.0
        if i > 0 && u < fade { a = u / fade }
        var z = 1.0
        if it.kind == "card" { z = 1.0 + 0.03 * (u / it.dur) }
        let w = Double(W) * z, h = Double(H) * z
        ctx.setAlpha(a)
        ctx.draw(image(it, u), in: CGRect(x: (Double(W) - w) / 2, y: (Double(H) - h) / 2, width: w, height: h))
    }
    var g = 1.0
    if t < 0.5 { g = t / 0.5 }
    if t > total - 0.8 { g = max(0, (total - t) / 0.8) }
    if g < 1 { ctx.setAlpha(1 - g); ctx.setFillColor(CGColor(red: 0.05, green: 0.07, blue: 0.13, alpha: 1)); ctx.fill(CGRect(x: 0, y: 0, width: W, height: H)) }
    CVPixelBufferUnlockBaseAddress(pb!, [])
    ad.append(pb!, withPresentationTime: CMTime(value: Int64(f), timescale: Int32(FPS)))
}
inp.markAsFinished()
let sem = DispatchSemaphore(value: 0); wr.finishWriting { sem.signal() }; sem.wait()
print("video done", total)

let comp = AVMutableComposition()
let va = AVURLAsset(url: out), aa = AVURLAsset(url: URL(fileURLWithPath: work + "/music.wav"))
let dur = CMTime(seconds: total, preferredTimescale: 600)
let vt = try await va.loadTracks(withMediaType: .video)[0], at = try await aa.loadTracks(withMediaType: .audio)[0]
try comp.addMutableTrack(withMediaType: .video, preferredTrackID: kCMPersistentTrackID_Invalid)!.insertTimeRange(CMTimeRange(start: .zero, duration: dur), of: vt, at: .zero)
try comp.addMutableTrack(withMediaType: .audio, preferredTrackID: kCMPersistentTrackID_Invalid)!.insertTimeRange(CMTimeRange(start: .zero, duration: dur), of: at, at: .zero)
let final = URL(fileURLWithPath: outPath)
try? FileManager.default.removeItem(at: final)
let ex = AVAssetExportSession(asset: comp, presetName: AVAssetExportPresetPassthrough)!
ex.outputURL = final; ex.outputFileType = .mp4
await ex.export()
print("export", ex.status.rawValue, ex.error as Any)
