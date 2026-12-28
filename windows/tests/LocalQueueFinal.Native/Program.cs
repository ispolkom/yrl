// Synthetic observer only. No file copying, remote native library, or product startup.
using System.Reflection;
using System.Globalization;
using System.IO;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Yrl.Client;
internal static class Program {
 static int checks;
 static void Check(bool ok,string name){if(!ok)throw new Exception(name);checks++;Console.WriteLine("PASS "+name);}
 static BindingFlags F=BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic;
 static T Control<T>(Window w,string n) where T:class=>w.FindName(n) as T??throw new Exception("missing "+n);
 static void Set(Window w,string n,object? value)=>w.GetType().GetField(n,F)!.SetValue(w,value);
 static object? Get(Window w,string n)=>w.GetType().GetField(n,F)!.GetValue(w);
 static object New(Type type,params object?[] values)=>Activator.CreateInstance(type,F,null,values,null)!;
 static void Refresh(Window w){w.GetType().GetMethod("RefreshRows",F)!.Invoke(w,null);w.UpdateLayout();w.Dispatcher.Invoke(()=>{},DispatcherPriority.ApplicationIdle);}
 static void Capture(Window w,string result,string output){
  w.UpdateLayout();var root=(FrameworkElement)VisualTreeHelper.GetChild(w,0);var size=root.RenderSize;var dpi=VisualTreeHelper.GetDpi(root);var dw=new DrawingVisual();
  using(var dc=dw.RenderOpen()){var brush=new VisualBrush(root){ViewboxUnits=BrushMappingMode.Absolute,Viewbox=new Rect(size),ViewportUnits=BrushMappingMode.Absolute,Viewport=new Rect(size),Stretch=Stretch.Fill,AlignmentX=AlignmentX.Left,AlignmentY=AlignmentY.Top};dc.DrawRectangle(brush,null,new Rect(size));}
  var bmp=new RenderTargetBitmap((int)Math.Ceiling(size.Width*dpi.DpiScaleX),(int)Math.Ceiling(size.Height*dpi.DpiScaleY),96*dpi.DpiScaleX,96*dpi.DpiScaleY,PixelFormats.Pbgra32);bmp.Render(dw);var p=new PngBitmapEncoder();p.Frames.Add(BitmapFrame.Create(bmp));using var fs=File.Create(Path.Combine(output,result+".png"));p.Save(fs);Console.WriteLine($"CAPTURE {result} {bmp.PixelWidth}x{bmp.PixelHeight}");
 }
 [STAThread] public static int Main(string[] args){
  if(args.Length==4&&args[0]=="child")return Child(args[1],args[2],args[3]);
  string output=Path.Combine(Path.GetTempPath(),"BSI-WPF-QueueFinal-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(output);using var log=new StreamWriter(Path.Combine(output,"fixture.log")){AutoFlush=true};Console.SetOut(log);Console.SetError(log);
  try{int phases=0;foreach(string lang in new[]{"en","ru"})foreach(string theme in new[]{"light","dark"}) {
   string slot=Directory.CreateDirectory(Path.Combine(output,lang+"-"+theme)).FullName;
   var psi=new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true};foreach(string arg in new[]{Assembly.GetExecutingAssembly().Location,"child",lang,theme,slot})psi.ArgumentList.Add(arg);
   using var proc=Process.Start(psi)??throw new Exception("child start");var std=proc.StandardOutput.ReadToEndAsync();var err=proc.StandardError.ReadToEndAsync();if(!proc.WaitForExit(30000))throw new Exception("child timed out");
   string text=std.GetAwaiter().GetResult()+err.GetAwaiter().GetResult();File.WriteAllText(Path.Combine(slot,"run.log"),text);Console.WriteLine(text);if(proc.ExitCode!=0||!text.Contains("QUEUE_FINAL_PASS=10"))throw new Exception(lang+" "+theme+" failed");phases++;
  }
  Console.WriteLine($"NATIVE_QUEUE_FINAL_PHASES={phases}");MessageBox.Show($"NATIVE_QUEUE_FINAL_PHASES={phases}\n{output}","Synthetic offline queue",MessageBoxButton.OK,MessageBoxImage.Information);return 0;
  }catch(Exception e){Console.Error.WriteLine(e);MessageBox.Show(e.Message+"\n"+output,"Synthetic offline queue FAIL",MessageBoxButton.OK,MessageBoxImage.Error);return 1;}
 }
 static int Child(string lang,string theme,string output){
  try{
   CultureInfo.CurrentCulture=CultureInfo.CurrentUICulture=CultureInfo.GetCultureInfo(lang=="en"?"en-US":"ru-RU");
   Check(!File.Exists(Path.Combine(AppContext.BaseDirectory,"yrl_windows.dll")),"remote native DLL absent");
   var a=new Application{ShutdownMode=ShutdownMode.OnExplicitShutdown};
   a.Resources.MergedDictionaries.Add(new ResourceDictionary{Source=new Uri("pack://application:,,,/Yrl.Client;component/"+(theme=="dark"?"NodeTheme.xaml":"NodeThemeLight.xaml"))});
   var asm=typeof(LocalUiText).Assembly;Type item=asm.GetType("Yrl.Client.LocalCopyItem")!,row=asm.GetType("Yrl.Client.LocalCopyRow")!,state=asm.GetType("Yrl.Client.LocalCopyState")!,stamp=asm.GetType("Yrl.Client.LocalFileStamp")!,win=asm.GetType("Yrl.Client.LocalCopyQueueWindow")!;
   var time=new DateTime(2026,1,1);var fakeStamp=New(stamp,100L,time,time,0UL,0UL,0UL,0L,false);var items=Array.CreateInstance(item,4);var rows=Array.CreateInstance(row,4);var states=new[]{"Saved","Copying","Verifying","Queued"};
   for(int i=0;i<4;i++){var it=New(item,$"C:\\synthetic\\{i}.txt",$"C:\\synthetic-target\\{i}.txt",100L,time,fakeStamp);items.SetValue(it,i);rows.SetValue(New(row,it,Enum.Parse(state,states[i]),i==1?40L:i==2?90L:0L,""),i);}
   Window w=(Window)New(win,items);w.Show();Refresh(w);
   var start=Control<Button>(w,"Start");var cancel=Control<Button>(w,"Cancel");var close=Control<Button>(w,"CloseButton");var list=Control<ListView>(w,"Rows");var summary=Control<TextBlock>(w,"Summary");var outcome=Control<TextBlock>(w,"OutcomeText");var speed=Control<TextBlock>(w,"Speed");var bar=Control<ProgressBar>(w,"Overall");
   Check(start.IsEnabled&&bar.Value==0,"initial queue not started");
   using var token=new CancellationTokenSource();Set(w,"_snapshot",rows);Set(w,"_cancel",token);start.IsEnabled=false;cancel.IsEnabled=true;close.IsEnabled=false;list.SelectedIndex=1;Refresh(w);
   var active=Control<TextBox>(w,"FullStatus").Text;Check(active.StartsWith(LocalUiText.T("Копирование","Copying")),"active state visible");Check(bar.Value==1&&bar.Maximum==4,"one confirmed item");
   Capture(w,"active",output);
   speed.Text="synthetic prior rate";
   Set(w,"_cancel",null);Set(w,"_unexpected",true);cancel.IsEnabled=false;close.IsEnabled=true;Refresh(w);
   Check(speed.Text=="","no stale rate");Check(outcome.Text.StartsWith(LocalUiText.T("Неопределённый итог","Uncertain outcome")),"uncertain final outcome");
   Check(summary.Text.Contains(LocalUiText.T("Без подтверждения: 3","Unconfirmed: 3")),"explicit unconfirmed count");
   for(int i=1;i<4;i++){list.SelectedIndex=i;Refresh(w);if(!Control<TextBox>(w,"FullStatus").Text.StartsWith(LocalUiText.T("Итог не подтверждён","Outcome unconfirmed")))throw new Exception("stale live label "+i);}Check(true,"all three unconfirmed last states");
   Check(ReferenceEquals(Get(w,"_snapshot"),rows)&&bar.Value==1&&bar.Maximum==4,"snapshot preserved and no inflated progress");Check(!start.IsEnabled&&!cancel.IsEnabled&&close.IsEnabled,"stopped controls");
   Capture(w,"final",output);w.Close();a.Shutdown();Console.WriteLine($"QUEUE_FINAL_PASS={checks}");return 0;
  }catch(Exception e){Console.Error.WriteLine(e);return 1;}
 }
}
