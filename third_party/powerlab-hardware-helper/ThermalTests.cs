using LibreHardwareMonitor.Hardware;
using RAMSPDToolkit.SPD.Interfaces;
using System.Reflection;
static class ThermalTests {
 sealed class Settings : ISettings {public bool Contains(string n)=>false;public void SetValue(string n,string v){}public string GetValue(string n,string v)=>v;public void Remove(string n){}}
 sealed class Device : Hardware {public Device():base("mock",new Identifier("mock"),new Settings()){} public override HardwareType HardwareType=>HardwareType.Cpu;public override void Update(){}public void Add(ISensor s)=>ActivateSensor(s);}
 sealed class Thermal : IThermalSensor { public bool Success=true,Throw=false; public bool HasThermalSensor=>true;public float Temperature=>42;public float TemperatureResolution=>.125f;public float ThermalSensorLowLimit=>0;public float ThermalSensorHighLimit=>90;public bool UpdateTemperature()=>Throw?throw new IOException("mock read failure"):Success;}
 public static int Run(){
  var device=new Device();var thermal=new Thermal();var type=typeof(Computer).Assembly.GetType("LibreHardwareMonitor.Hardware.Memory.Sensors.SpdThermalSensor",true)!;
  var obj=Activator.CreateInstance(type,BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic,null,new object[]{"mock DIMM",0,SensorType.Temperature,device,new Settings(),thermal},null)!;
  var sensor=(ISensor)obj;device.Add(sensor);var update=type.GetMethod("UpdateSensor")!;
  void Check(bool ok){if(!ok)throw new Exception("thermal regression failed");}
  Check((bool)update.Invoke(obj,null)!&&sensor.Value==42);
  thermal.Success=false;Check(!(bool)update.Invoke(obj,null)!&&sensor.Value==null);
  thermal.Success=true;update.Invoke(obj,null);device.InvalidateDynamicReadings();Check(sensor.Value==null&&sensor.Max==42);
  update.Invoke(obj,null);thermal.Throw=true;try{update.Invoke(obj,null);throw new Exception("expected read failure");}catch(TargetInvocationException ex) when(ex.InnerException is IOException){}
  Check(sensor.Value==null);return 4;
 }
}
