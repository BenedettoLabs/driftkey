import AVFoundation
import CoreGraphics
import ImageIO
import Foundation

struct Seg { var files:[String]; var start:Double; var dur:Double; var z0:Double; var z1:Double; var seqFps:Double }
let work = CommandLine.arguments[1]
let outPath = CommandLine.arguments[2]
let dir = work + "/scenes/"
func img(_ n:String)->CGImage { let u = URL(fileURLWithPath: dir+n+".png") as CFURL; return CGImageSourceCreateImageAtIndex(CGImageSourceCreateWithURL(u,nil)!,0,nil)! }
let term = (0..<26).map { String(format:"t_%03d",$0) }
let fade = 0.45
var plan:[(files:[String], dur:Double, z0:Double, z1:Double, fps:Double)] = [
 (["c_title"],4.0,1.0,1.04,1),
 (["c_problem"],4.0,1.0,1.04,1),
 (term,8.0,1.0,1.03,7),
 (["d_incident"],7.0,1.0,1.07,1),
 (["d_timeline"],6.0,1.0,1.06,1),
 (["d_respond"],6.0,1.0,1.06,1),
 (["d_alerts"],6.0,1.0,1.06,1),
 (["c_feat"],7.0,1.0,1.03,1),
 (["c_end"],5.5,1.0,1.03,1),
]
var segs:[Seg]=[]; var t0=0.0
for p in plan { segs.append(Seg(files:p.files,start:t0,dur:p.dur,z0:p.z0,z1:p.z1,seqFps:p.fps)); t0 += p.dur - fade }
let total = segs.last!.start + segs.last!.dur
var cache:[String:CGImage]=[:]
func get(_ n:String)->CGImage { if let c=cache[n]{return c}; let i=img(n); cache[n]=i; return i }
let W=1920,H=1080,FPS=30
let out = URL(fileURLWithPath: work + "/silent.mp4")
try? FileManager.default.removeItem(at: out)
let wr = try AVAssetWriter(outputURL: out, fileType: .mp4)
let inp = AVAssetWriterInput(mediaType: .video, outputSettings: [AVVideoCodecKey:AVVideoCodecType.h264, AVVideoWidthKey:W, AVVideoHeightKey:H, AVVideoCompressionPropertiesKey:[AVVideoAverageBitRateKey:6_000_000]])
let ad = AVAssetWriterInputPixelBufferAdaptor(assetWriterInput: inp, sourcePixelBufferAttributes: [kCVPixelBufferPixelFormatTypeKey as String:kCVPixelFormatType_32BGRA, kCVPixelBufferWidthKey as String:W, kCVPixelBufferHeightKey as String:H])
wr.add(inp); wr.startWriting(); wr.startSession(atSourceTime: .zero)
func draw(_ ctx:CGContext, _ s:Seg, _ t:Double, _ alpha:Double) {
  let u = max(0,min(1,(t-s.start)/s.dur))
  let idx = min(s.files.count-1, Int((t-s.start)*s.seqFps))
  let im = get(s.files[max(0,idx)])
  let z = s.z0 + (s.z1-s.z0)*u
  let w = Double(W)*z, h = Double(H)*z
  ctx.setAlpha(alpha)
  ctx.draw(im, in: CGRect(x:(Double(W)-w)/2, y:(Double(H)-h)/2, width:w, height:h))
}
let frames = Int(total*Double(FPS))
for f in 0..<frames {
  let t = Double(f)/Double(FPS)
  while !inp.isReadyForMoreMediaData { Thread.sleep(forTimeInterval:0.005) }
  var pb:CVPixelBuffer?; CVPixelBufferPoolCreatePixelBuffer(nil, ad.pixelBufferPool!, &pb)
  CVPixelBufferLockBaseAddress(pb!,[])
  let ctx = CGContext(data: CVPixelBufferGetBaseAddress(pb!), width:W, height:H, bitsPerComponent:8, bytesPerRow:CVPixelBufferGetBytesPerRow(pb!), space:CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue)!
  ctx.setFillColor(CGColor(red:0.05,green:0.07,blue:0.13,alpha:1)); ctx.fill(CGRect(x:0,y:0,width:W,height:H))
  for (i,s) in segs.enumerated() where t >= s.start && t < s.start+s.dur+0.0001 {
    var a = 1.0
    if i > 0 && t < s.start+fade { a = (t-s.start)/fade }
    draw(ctx, s, t, a)
  }
  // fade to black at very end and from black at start
  var g = 1.0
  if t < 0.5 { g = t/0.5 }
  if t > total-0.8 { g = max(0,(total-t)/0.8) }
  if g < 1 { ctx.setAlpha(1-g); ctx.setFillColor(CGColor(red:0.05,green:0.07,blue:0.13,alpha:1)); ctx.fill(CGRect(x:0,y:0,width:W,height:H)) }
  CVPixelBufferUnlockBaseAddress(pb!,[])
  ad.append(pb!, withPresentationTime: CMTime(value:Int64(f), timescale:Int32(FPS)))
}
inp.markAsFinished()
let sem = DispatchSemaphore(value:0); wr.finishWriting { sem.signal() }; sem.wait()
print("video done", total)
// add the music
let comp = AVMutableComposition()
let va = AVURLAsset(url: out); let aa = AVURLAsset(url: URL(fileURLWithPath:work + "/music.wav"))
let dur = CMTime(seconds: total, preferredTimescale: 600)
let vt = try await va.loadTracks(withMediaType:.video)[0]; let at = try await aa.loadTracks(withMediaType:.audio)[0]
try comp.addMutableTrack(withMediaType:.video, preferredTrackID:kCMPersistentTrackID_Invalid)!.insertTimeRange(CMTimeRange(start:.zero,duration:dur), of: vt, at:.zero)
try comp.addMutableTrack(withMediaType:.audio, preferredTrackID:kCMPersistentTrackID_Invalid)!.insertTimeRange(CMTimeRange(start:.zero,duration:dur), of: at, at:.zero)
let final = URL(fileURLWithPath:outPath)
try? FileManager.default.removeItem(at: final)
let ex = AVAssetExportSession(asset: comp, presetName: AVAssetExportPresetPassthrough)!
ex.outputURL = final; ex.outputFileType = .mp4
await ex.export()
print("export", ex.status.rawValue, ex.error as Any)
