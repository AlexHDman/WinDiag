using System.Diagnostics;
using System.Reflection;
using System.Text;
using System.Text.Json;
static class Access {
 internal static string State="INITIALIZATION_ERROR";
 internal static string Snapshot="{}";
 internal static bool ReaderGateReady;
 static FileStream? Lease;
 static string? LeasePath;
 internal static void BeginProtectedRead(){
  using var j=JsonDocument.Parse(Snapshot);
  if(!ReaderGateReady)throw new InvalidOperationException("Protected reader gate is blocked");
  LeasePath=j.RootElement.GetProperty("lease_path").GetString()!;
  Directory.CreateDirectory(Path.GetDirectoryName(LeasePath)!);
  Lease=new FileStream(LeasePath,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.Read);
  var bytes=Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new{pid=Environment.ProcessId,state="PROTECTED_READING",boot_id=j.RootElement.GetProperty("boot_id").GetString()}));
  Lease.Write(bytes);Lease.Flush(true);
 }
 internal static void EndProtectedRead(bool clean){
  if(Lease==null)return;
  Lease.Dispose();Lease=null;
  if(clean)File.Delete(LeasePath!); // created exclusively above; global reader mutex still held
 }

 internal static void RecordAbort(string reason){
  var path=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"EXPC","HardwareMonitor","uncertain-reader.json");Directory.CreateDirectory(Path.GetDirectoryName(path)!);
  string boot="UNKNOWN";try{using var j=JsonDocument.Parse(Snapshot);boot=j.RootElement.GetProperty("boot_id").GetString()??boot;}catch{}
  File.WriteAllText(path,JsonSerializer.Serialize(new{boot_id=boot,reason,timestamp=DateTimeOffset.UtcNow}));
 }
 internal static int Probe(){
  try {
   using var resource=Assembly.GetExecutingAssembly().GetManifestResourceStream("Shared.Detection.ps1")!;
   using var reader=new StreamReader(resource,Encoding.UTF8);
   var script="[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);\n"+reader.ReadToEnd()+"\nGet-WsdPawnIo | ConvertTo-Json -Depth 10 -Compress";
   var start=new ProcessStartInfo("powershell.exe"){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
   foreach(var arg in new[]{"-NoLogo","-NoProfile","-NonInteractive","-EncodedCommand",Convert.ToBase64String(Encoding.Unicode.GetBytes(script))})start.ArgumentList.Add(arg);
   using var process=Process.Start(start)!;
   var output=process.StandardOutput.ReadToEndAsync();var error=process.StandardError.ReadToEndAsync();
   if(!process.WaitForExit(20000)){process.Kill(true);State="INITIALIZATION_ERROR";Snapshot="{\"state\":\"INITIALIZATION_ERROR\",\"reason\":\"dependency detection timed out\"}";return -1;}
   Snapshot=output.GetAwaiter().GetResult().Trim();
   if(Snapshot.Length>65536)throw new InvalidDataException("Detection output cap exceeded");
   using var json=JsonDocument.Parse(Snapshot);State=json.RootElement.GetProperty("state").GetString()??"INITIALIZATION_ERROR";
   ReaderGateReady=json.RootElement.GetProperty("reader_gate").GetString()=="READY";return json.RootElement.GetProperty("open_win32").GetInt32();
  } catch(Exception ex){State="INITIALIZATION_ERROR";Snapshot=JsonSerializer.Serialize(new{state=State,error=ex.Message});return -1;}
 }
 internal static bool Permitted(bool admin,bool requested)=>admin&&requested;
 internal static string Reason(int error,bool admin,bool requested)=>error switch {
  5=>"PawnIO device OPEN_EXISTING denied: Win32 5 (Access denied); protected sensors unavailable in this process",
  2 or 3=>"PawnIO device absent or not started (Win32 "+error+"); no automatic installation/start; "+State,
  not 0=>"PawnIO detection failed: Win32 "+error+" / "+State,
  _ when !Permitted(admin,requested)=>"PawnIO device exists; protected access disabled until explicit elevated session",
  _=>"PawnIO state="+State+"; individual modules/sensors determine coverage"
 };
}
