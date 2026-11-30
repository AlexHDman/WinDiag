using LibreHardwareMonitor.Hardware;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Security.Principal;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;

[assembly: SupportedOSPlatform("windows")]
record Reading(string id,string label,string group,string unit,string state,string kind,string confidence,string source,long ts,double? value,string? reason,string sensor,string[] notes) {
 public string hardware_id {get;init;} = "provider/lhm";
 public double? raw_value {get;init;}
 public string? raw_unit {get;init;}
}
static class Program {
 static readonly JsonSerializerOptions JsonOptions=new(){DefaultIgnoreCondition=JsonIgnoreCondition.WhenWritingNull};
 static readonly List<Reading> Failures=new();
 static readonly Dictionary<string,Reading> Known=new();
 static readonly bool Admin=DetectAdmin();
 static bool DetectAdmin(){using var identity=WindowsIdentity.GetCurrent();return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);}
 static int AccessError;
 static string AccessReason="Not probed";
 static bool Extended;
 static volatile bool StopRequested;
 static readonly int IntervalMs = int.TryParse(Environment.GetEnvironmentVariable("POWERLAB_HELPER_INTERVAL_MS"), out int interval)
    ? Math.Clamp(interval, 1000, 60000) : 3000;
 static long Now=>DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
 static void Emit(IEnumerable<Reading> rows,uint index=0) {var ts=Now;Console.WriteLine(JsonSerializer.Serialize(new {v=1,t="sample",sample=new {index,ts,window_ms=IntervalMs,elapsed_ms=0,warmup=false,metrics=rows}},JsonOptions));}
 static Reading Missing(string id,string label,string group,string reason,string state="UNSUPPORTED")=>new(id,label,group,"",state,"measured","low","LibreHardwareMonitor 0.9.6 / EXPC read-only",Now,null,reason,id,Array.Empty<string>());
 static void Stage(string name) => Emit(new[]{Missing("lhm.discovery","Hardware discovery","System",name,"NO_DATA")});

 static object Identity(string path)
 {
    using var file = File.OpenRead(path);
    var info = FileVersionInfo.GetVersionInfo(path);
    return new {path, version=info.FileVersion, sha256=Convert.ToHexString(SHA256.HashData(file))};
 }

 static int Main(string[] args) {
  Console.OutputEncoding=new System.Text.UTF8Encoding(false);
  if(args.Contains("--self-test"))return SelfTest();
  if(args.Contains("--identify"))
  {
     Console.WriteLine(JsonSerializer.Serialize(new {
         helper=Identity(Environment.ProcessPath!),
         assembly=Identity(typeof(Program).Assembly.Location),
         lhm=Identity(typeof(Computer).Assembly.Location)
     }));
     return 0;
  }
  bool once=args.Contains("--once");
  if(!once&&!args.Contains("--diagnose")) {var gate=Task.Run(Console.ReadLine);if(!gate.Wait(10000)||gate.Result!="start")return 3;
   // EOF/stop requests cleanup between complete hardware operations; never abort a register transaction.
   new Thread(()=>{try{Console.ReadLine();}finally{StopRequested=true;}}){IsBackground=true}.Start();
  }
  ExpcThermal.NativeTelemetryOwned=true;
  Extended=Admin && Environment.GetEnvironmentVariable("POWERLAB_HARDWARE_MODE")!="restricted";

  if(args.Contains("--diagnose")){InitializeAccess();Console.WriteLine(JsonSerializer.Serialize(new {admin=Admin,extended_requested=Extended,access_allowed=LibreHardwareMonitor.PawnIo.PawnIo.AccessAllowed,device_open_win32=AccessError,reason=AccessReason,dependency=JsonSerializer.Deserialize<JsonElement>(Access.Snapshot),super_io="Nuvoton and supported Gigabyte ITE monitor-only; locked or unaudited controllers unavailable",storage="blocked: SMART enable side effects"}));return 0;}
  using var unique=new Mutex(false,"Global\\EXPC.HardwareMonitor.Reader");bool owned=false;
  var computer=new Computer();
  try {
   try{owned=unique.WaitOne(0);}catch(AbandonedMutexException){owned=true;Access.RecordAbort("Abandoned hardware reader");throw new InvalidOperationException("Previous hardware reader was abandoned; new protected read refused");}
   if(!owned){Emit(new[]{Missing("lhm.discovery","Hardware reader","System","Another helper owns polling","ERROR")});return 4;}
   if(StopRequested)return 0;
   Stage("probe_pawnio");
   InitializeAccess();
   if(StopRequested)return 0;
   if(LibreHardwareMonitor.PawnIo.PawnIo.AccessAllowed)Access.BeginProtectedRead();
   // A verified absent driver cannot have an active protected transaction in
   // this process. Allow the confirmed installer to take the shared lock.
   if(Access.State=="ABSENT" && AccessError is 2 or 3)
   {
      unique.ReleaseMutex();
      owned=false;
   }
   Stage("open_computer");computer.Open();
   foreach(var stage in new[]{"CPU","GPU","Memory","Motherboard"}) {
    if(StopRequested)break;
    Stage("initialize_"+stage.ToLowerInvariant());
    try {switch(stage){case "CPU":computer.IsCpuEnabled=true;break;case "GPU":computer.IsGpuEnabled=true;break;case "Memory":computer.IsMemoryEnabled=true;break;case "Motherboard":
     if(LibreHardwareMonitor.PawnIo.PawnIo.AccessAllowed)computer.IsMotherboardEnabled=true;
     else Failures.Add(Missing("lhm.board","Motherboard / fans","Motherboard",AccessReason,
          Access.State=="ABSENT" ? "UNSUPPORTED" : "NO_DATA"));
     break;}
    }catch(Exception ex){Failures.Add(Missing("lhm.failure."+stage,stage,stage=="Memory"?"RAM":stage=="CPU"?"CPU":stage=="GPU"?"GPU":"Motherboard",ex.GetType().Name+": "+ex.Message,"ERROR"));}
   }
   foreach(var board in computer.Hardware.Where(h=>h.HardwareType==HardwareType.Motherboard)){
    var profile=board.GetType().GetProperty("Model")?.GetValue(board)?.ToString()??"UNKNOWN";
    var discovery=board.GetType().GetProperty("DiscoveryReport")?.GetValue(board)?.ToString()??"No controller report";
    var controllers=board.SubHardware.Where(h=>h.HardwareType==HardwareType.SuperIO).ToArray();
    string detail=controllers.Length==0 ? "No supported unlocked controller: "+discovery : discovery;
    Failures.Add(Missing("lhm.board.discovery","Super I/O","Motherboard",detail,
        controllers.Length==0 ? "UNSUPPORTED" : "NO_DATA") with {
            hardware_id=board.Identifier.ToString(),
            notes=new[]{"board="+board.Name,"profile="+profile,"monitor_policy=Nuvoton / supported Gigabyte ITE; no firmware unlock or fan configuration"}
                .Concat(controllers.Select(c=>"controller="+c.Name+" "+c.Identifier)).ToArray()
        });
   }
   Failures.Add(Missing("lhm.storage","Storage sensors","Storage","Disabled: upstream DiskInfoToolkit may enable SMART; no hardware settings changed"));
   Failures.Add(Missing("lhm.access","Protected sensor access","System",AccessReason,"NO_DATA") with {notes=new[]{"admin="+Admin,"extended_requested="+Extended,"device_open_win32="+AccessError,"pawnio="+Access.Snapshot,"module_release=official 0.2.2; hashes verified before module load"}});
   foreach(var diagnostic in LibreHardwareMonitor.PawnIo.PawnIo.AccessDiagnostics.Distinct())
    Failures.Add(Missing("lhm.access.module."+Failures.Count,"LHM module access","System",diagnostic,"NO_DATA"));
   if(!computer.Hardware.Any(h=>h.HardwareType==HardwareType.Memory&&h.Identifier.ToString().Contains("dimm")))
    Failures.Add(Missing("lhm.dimm","DIMM temperature","RAM",AccessError!=0?AccessReason:"No supported DIMM thermal source discovered; SMBus/SPD support is not confirmed","NO_DATA") with {unit="°C"});
   Stage("first_sensor_read");uint index=0;
   do {
    if(StopRequested)break;
    var pollTimer=Stopwatch.StartNew(); var rows=new List<Reading>();foreach(var hw in computer.Hardware)Read(hw,rows);
    Aggregate(rows,"P-Core #","Clock","lhm.cpu.p-clock","P-core average clock","CPU","MHz");
    Aggregate(rows,"E-Core #","Clock","lhm.cpu.e-clock","E-core average clock","CPU","MHz");
    var ram=rows.Where(x=>x.sensor.StartsWith("/ram/data/")&&x.value.HasValue).ToArray();
    if(ram.Length==2)rows.Add(Derived("lhm.ram.total","Physical memory total","RAM","GiB",ram.Sum(x=>x.value!.Value),ram));
    var dimms=rows.Where(x=>x.group=="RAM"&&x.unit=="°C").ToArray();
    if(dimms.Length>0){rows.Add(AggregateValues("lhm.ram.temp.avg","DIMM average temperature","RAM","°C",dimms,false));rows.Add(AggregateValues("lhm.ram.temp.max","DIMM maximum temperature","RAM","°C",dimms,true));}
    // A previously discovered disappearing sensor is explicit missing, never a retained OK.
    foreach(var r in rows){if(!Known.ContainsKey(r.id)&&Known.Count>=480)throw new InvalidOperationException("Distinct sensor cap exceeded");Known[r.id]=r;}
    foreach(var r in Known.Values.ToArray())if(!rows.Any(x=>x.id==r.id))rows.Add(r with {state=rows.Any(x=>x.state=="ERROR"&&r.label.StartsWith(x.label+" · "))?"ERROR":"NO_DATA",value=null,raw_value=null,reason=rows.Any(x=>x.state=="ERROR"&&r.label.StartsWith(x.label+" · "))?"Hardware update failed; previous value invalidated":"Sensor disappeared from current poll",ts=Now});
    rows.AddRange(Failures);
    rows.Add(new Reading("lhm.ready","Hardware discovery complete","System","", "OK","measured","high","EXPC helper lifecycle",Now,1,null,"discovery",new[]{"admin="+Admin,"extended_requested="+Extended,"Discovery performed once; no driver install/start"}));
    if(rows.Count>512)throw new InvalidOperationException("Frame sensor cap exceeded"); Emit(rows,++index);
    if(!once)while(!StopRequested && pollTimer.ElapsedMilliseconds<IntervalMs)Thread.Sleep(20);
   }while(!once&&!StopRequested);
   return 0;
  }catch(Exception ex){
   string error=ex.GetType().Name+": "+ex.Message;
   Console.Error.WriteLine(error);
   Emit(new[]{Missing("lhm.discovery","Hardware reader","System",error,"ERROR")});
   return 2;
  }
  finally{
   bool clean=true;
   try{computer.Close();}catch(Exception ex){clean=false;Console.Error.WriteLine("LHM cleanup: "+ex.Message);}
   try{Access.EndProtectedRead(clean&&!LibreHardwareMonitor.PawnIo.PawnIo.CleanupUncertain);}
   catch(Exception ex){Console.Error.WriteLine("Protected lease retained: "+ex.Message);}
   finally{if(owned)unique.ReleaseMutex();}
  }
 }
 static void InitializeAccess() {
  AccessError=Access.Probe(); AccessReason=Access.Reason(AccessError,Admin,Extended);
  if(!Access.ReaderGateReady){using var state=JsonDocument.Parse(Access.Snapshot);AccessReason+="; "+(state.RootElement.TryGetProperty("reader_gate_reason",out var why)?why.GetString():"Reader safety gate unavailable");}
  LibreHardwareMonitor.PawnIo.PawnIo.AccessAllowed=Access.Permitted(Admin,Extended)&&AccessError==0&&Access.State=="ACCESSIBLE"&&Access.ReaderGateReady;
  LibreHardwareMonitor.PawnIo.PawnIo.AccessDenialReason=AccessReason;
 }
 static void Read(IHardware hw,List<Reading> rows) {
  if(StopRequested)return;
  var start=rows.Count;try {
   if(hw is Hardware dynamicHardware)dynamicHardware.InvalidateDynamicReadings();
   hw.Update();var ts=Now;
   foreach(var s in hw.Sensors){
    // PDH owns CPU load. Measured LHM power stays attributed to the original sensor and remains separate from EMI.
    if(hw.HardwareType==HardwareType.Cpu && s.SensorType==SensorType.Load)continue;
    if(rows.Count>=480)throw new InvalidOperationException("Sensor cap 480 exceeded");
    if(s.SensorType==SensorType.Control)continue;
    if(hw.HardwareType==HardwareType.GpuNvidia && s.SensorType is not (SensorType.Voltage or SensorType.Fan or SensorType.Temperature or SensorType.Current or SensorType.Power))continue;
    // DIMM limits/resolution have Temperature type too. Only index 0 is the live thermal sensor.
    if(hw.HardwareType==HardwareType.Memory && hw.Identifier.ToString().Contains("dimm") && s.SensorType==SensorType.Temperature && s.Index!=0)continue;
    var group=hw.HardwareType.ToString() switch {"Cpu"=>"CPU","Memory"=>"RAM","Storage"=>"Storage","Motherboard" or "SuperIO"=>"Motherboard",var t when t.StartsWith("Gpu")=>"GPU",_=>"System"};
    if(s.SensorType==SensorType.Fan)group="Cooling";
    var unit=s.SensorType.ToString() switch {"Temperature"=>"°C","Clock"=>"MHz","Voltage"=>"V","Fan"=>"RPM","Power"=>"W","Load" or "Level"=>"%","Data"=>"GiB","SmallData"=>"MiB","Throughput"=>"B/s",_=>s.SensorType.ToString()};
    var r=Normalize("lhm"+s.Identifier+"/"+Uri.EscapeDataString(s.Name),hw.Name+" · "+s.Name,group,unit,s.Value,ts,s.Identifier.ToString()) with {hardware_id=hw.Identifier.ToString()};
    if(s.Name.Contains("Average")||s.Name.Contains("Max")||s.SensorType is SensorType.Load or SensorType.Throughput)r=r with {kind="derived"};
    rows.Add(r);
   }
  }catch(Exception ex){rows.RemoveRange(start,rows.Count-start);rows.Add(Missing("lhm.error"+hw.Identifier,hw.Name,"System",ex.GetType().Name+": "+ex.Message,"ERROR"));}
  // A failed parent must not erase successful siblings or suppress its subdevices.
  foreach(var sub in hw.SubHardware)Read(sub,rows);
 }
 internal static Reading Normalize(string id,string label,string group,string unit,double? value,long ts,string sensor) {
  double? raw=value.HasValue&&double.IsFinite(value.Value)?value:null;
  string? reason=null;string state;
  if(!value.HasValue){state="NO_DATA";reason=(group is "CPU" or "RAM") && !LibreHardwareMonitor.PawnIo.PawnIo.AccessAllowed?AccessReason:"LHM did not publish this sensor; support is not established";}
  else if(!double.IsFinite(value.Value)){state="ERROR";reason="Non-finite sensor value: "+value.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);value=null;}
  else if(value<0&&unit!="°C"){state="SUSPECT";reason="Negative reading for non-negative quantity";}
  else state=value==0?"ZERO":"OK";
  return new(id,label,group,unit,state,"measured","medium","LibreHardwareMonitor 0.9.6 / "+sensor,ts,value,reason,sensor,Array.Empty<string>()) {raw_value=raw,raw_unit=unit};
 }
 static Reading Derived(string id,string label,string group,string unit,double value,Reading[] inputs)=>new(id,label,group,unit,value==0?"ZERO":"OK","derived","medium","LibreHardwareMonitor / aggregate",inputs.Min(x=>x.ts),value,null,id,inputs.Select(x=>x.sensor).ToArray()) {hardware_id=string.Join(" + ",inputs.Select(x=>x.hardware_id).Distinct())};
 static Reading AggregateValues(string id,string label,string group,string unit,Reading[] inputs,bool max) {
  if(inputs.Length==0||inputs.Any(x=>x.state is not ("OK" or "ZERO")))return Missing(id,label,group,"Incomplete input set; aggregate unavailable","NO_DATA") with {unit=unit,kind="derived"};
  return Derived(id,label,group,unit,max?inputs.Max(x=>x.value!.Value):inputs.Average(x=>x.value!.Value),inputs);
 }
 static void Aggregate(List<Reading> rows,string name,string type,string id,string label,string group,string unit) {
  var inputs=rows.Where(x=>x.group==group&&x.sensor.Contains("/"+type.ToLowerInvariant()+"/")&&x.label.Contains(" · "+name)).ToArray();
  rows.Add(AggregateValues(id,label,group,unit,inputs,false));
 }
 static int SelfTest() {
  int n=0;void Check(bool x){if(!x)throw new Exception("self test "+n+" failed");n++;}
  var a=Normalize("a","a","CPU","W",0,123,"a");Check(a.state=="ZERO"&&a.value==0);
  Check(Normalize("a","a","CPU","W",null,123,"a").state=="NO_DATA");
  Check(Normalize("a","a","CPU","W",-1,123,"a").state=="SUSPECT");
  Check(Normalize("a","a","CPU","W",double.NaN,123,"a").value==null);
  Check(AggregateValues("x","x","CPU","MHz",Array.Empty<Reading>(),false).value==null);
  Check(AggregateValues("x","x","CPU","MHz",new[]{a,a with {state="NO_DATA",value=null}},false).value==null);
  Check(AggregateValues("x","x","CPU","MHz",new[]{a with {value=100,state="OK"},a with {value=200,state="OK"}},false).value==150);
  Check(AggregateValues("x","x","CPU","MHz",new[]{a},false).ts==123);
  var gpu=a with {hardware_id="/gpu-nvidia/0",sensor="/gpu-nvidia/0/fan/1"};
  using(var frame=JsonDocument.Parse(JsonSerializer.Serialize(gpu)))Check(frame.RootElement.GetProperty("hardware_id").GetString()=="/gpu-nvidia/0");
  Check(AggregateValues("x","x","CPU","MHz",new[]{gpu,gpu},false).hardware_id=="/gpu-nvidia/0");
  Check(a.raw_value==0&&a.raw_unit=="W");
  Check(Normalize("a","a","GPU","W",-1,123,"a").raw_value==-1);
  Check(Normalize("a","a","CPU","W",null,123,"a").raw_value==null);
  var invalid=Normalize("a","a","CPU","W",double.NaN,123,"a");Check(invalid.raw_value==null&&invalid.reason!.Contains("NaN"));
  Check(!Access.Permitted(false,false));Check(!Access.Permitted(true,false));Check(!Access.Permitted(false,true));Check(Access.Permitted(true,true));
  Check(Access.Reason(5,false,true).Contains("Win32 5"));Check(Access.Reason(2,true,true).Contains("absent"));Check(Access.Reason(0,true,false).Contains("disabled"));
  foreach(var bad in new[]{-1,131073,int.MaxValue}) {bool rejected=false;try{LibreHardwareMonitor.PawnIo.PawnIo.TransferBytes(bad);}catch(ArgumentOutOfRangeException){rejected=true;}Check(rejected);}
  Check(LibreHardwareMonitor.PawnIo.PawnIo.TransferBytes(131072)==1048576);
  foreach(var bad in new uint[]{0,7,9,uint.MaxValue}) {bool rejected=false;try{LibreHardwareMonitor.PawnIo.PawnIo.ValidateTransfer(bad,8);}catch(System.IO.InvalidDataException){rejected=true;}Check(rejected);}
  LibreHardwareMonitor.PawnIo.PawnIo.ValidateTransfer(8,8);Check(true);
  Check(ExpcThermal.Average(new float?[]{40,60})==50);
  Check(ExpcThermal.Average(new float?[]{40,null})==null);
  Check(ExpcThermal.Average(new float?[]{float.NaN})==null);
  Check(ExpcThermal.Average(Array.Empty<float?>())==null);
  Check(ExpcThermal.Average(new float?[]{0,0})==0);
  foreach(var resource in typeof(Computer).Assembly.GetManifestResourceNames().Where(x=>x.Contains(".PawnIo.")&&x.EndsWith(".bin"))) {
   using var stream=typeof(Computer).Assembly.GetManifestResourceStream(resource)!;using var bytes=new MemoryStream();stream.CopyTo(bytes);
   var data=bytes.ToArray();LibreHardwareMonitor.PawnIo.PawnIo.VerifyModule(resource,data);Check(true);
   data[0]^=1;bool rejected=false;try{LibreHardwareMonitor.PawnIo.PawnIo.VerifyModule(resource,data);}catch(InvalidDataException){rejected=true;}Check(rejected);
  }
  int released=0;
  Check(ExpcTransaction.Read(()=>0,()=>released++)==0 && released==1);
  bool readFailed=false;try{ExpcTransaction.Read<int>(()=>throw new InvalidOperationException("mock read failure"),()=>released++);}catch(InvalidOperationException){readFailed=true;}Check(readFailed&&released==2);
  bool releaseFailed=false;try{ExpcTransaction.Read(()=>1,()=>throw new InvalidOperationException("mock cleanup failure"));}catch(InvalidOperationException){releaseFailed=true;}Check(releaseFailed&&LibreHardwareMonitor.PawnIo.PawnIo.CleanupUncertain);
  ExpcTransaction.Read(()=>2,()=>{});Check(LibreHardwareMonitor.PawnIo.PawnIo.CleanupUncertain);
  LibreHardwareMonitor.PawnIo.PawnIo.CleanupUncertain=false;
  n+=ThermalTests.Run();
  var lpc=typeof(Computer).Assembly.GetType("LibreHardwareMonitor.Hardware.Motherboard.Lpc.LpcIO",throwOnError:true)!;
  var choose=lpc.GetMethod("MonitorOnlyIteChip",System.Reflection.BindingFlags.Static|System.Reflection.BindingFlags.NonPublic)!;
  Check(choose.Invoke(null,new object[]{(ushort)0x8689})!.ToString()=="IT8689E");
  Check(choose.Invoke(null,new object[]{(ushort)0x8695})!.ToString()=="IT87952E");
  Check(choose.Invoke(null,new object[]{(ushort)0xFFFF})!.ToString()=="Unknown");
  Console.WriteLine($"PASS {n} helper normalization/access/transfer/thermal tests");return 0;
 }
}




