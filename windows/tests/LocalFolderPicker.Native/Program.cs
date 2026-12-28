// Test the native local picker with a synthetic guest-owned folder only. No product startup.
using System.Reflection;
using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using Yrl.Client;
internal static class Program {
 static int checks;
 static void Check(bool ok,string name){if(!ok)throw new Exception(name);checks++;Console.WriteLine("PASS "+name);}
 static BindingFlags F=BindingFlags.Instance|BindingFlags.NonPublic;
 static object? Call(Window w,string n,params object[] values)=>w.GetType().GetMethod(n,F)!.Invoke(w,values);
 static T Control<T>(Window w,string n) where T:class=>w.FindName(n) as T??throw new Exception("missing "+n);
 static string? Destination(Window w)=>(string?)w.GetType().GetField("_destination",F)!.GetValue(w);
 static void Pump(Window w){w.UpdateLayout();w.Dispatcher.Invoke(()=>{},DispatcherPriority.ApplicationIdle);}
 static void Capture(Window w,string name,string output){
  Pump(w);var root=(FrameworkElement)VisualTreeHelper.GetChild(w,0);var size=root.RenderSize;var dpi=VisualTreeHelper.GetDpi(root);var dw=new DrawingVisual();
  using(var dc=dw.RenderOpen()){var brush=new VisualBrush(root){ViewboxUnits=BrushMappingMode.Absolute,Viewbox=new Rect(size),ViewportUnits=BrushMappingMode.Absolute,Viewport=new Rect(size),Stretch=Stretch.Fill,AlignmentX=AlignmentX.Left,AlignmentY=AlignmentY.Top};dc.DrawRectangle(brush,null,new Rect(size));}
  var bmp=new RenderTargetBitmap((int)Math.Ceiling(size.Width*dpi.DpiScaleX),(int)Math.Ceiling(size.Height*dpi.DpiScaleY),96*dpi.DpiScaleX,96*dpi.DpiScaleY,PixelFormats.Pbgra32);bmp.Render(dw);var p=new PngBitmapEncoder();p.Frames.Add(BitmapFrame.Create(bmp));using var fs=File.Create(Path.Combine(output,name+".png"));p.Save(fs);Console.WriteLine($"CAPTURE {name} {bmp.PixelWidth}x{bmp.PixelHeight}");
 }
 [STAThread] public static int Main(){
  var output=Path.Combine(Path.GetTempPath(),"BSI-WPF-LocalFolder-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(output);using var log=new StreamWriter(Path.Combine(output,"fixture.log")){AutoFlush=true};Console.SetOut(log);Console.SetError(log);
  try{
   CultureInfo.CurrentCulture=CultureInfo.CurrentUICulture=CultureInfo.GetCultureInfo("en-US");
   Check(!File.Exists(Path.Combine(AppContext.BaseDirectory,"yrl_windows.dll")),"remote native DLL absent");
   var a=new Application{ShutdownMode=ShutdownMode.OnExplicitShutdown};
   a.Resources.MergedDictionaries.Add(new ResourceDictionary{Source=new Uri("pack://application:,,,/Yrl.Client;component/NodeTheme.xaml")});
   var parent=Directory.CreateDirectory(Path.Combine(output,"parent")).FullName;
   var existing=Path.Combine(parent,"preserve.txt");File.WriteAllText(existing,"synthetic");
   var newPath=Path.Combine(parent,"YRL-local-folder");
   var w=new LocalFilesPreviewWindow();w.Show();Pump(w);
   var list=Control<ListView>(w,"DestinationFiles");var menu=list.ContextMenu;
   var item=menu.Items.OfType<MenuItem>().Single(m=>m.InputGestureText=="Ctrl+Shift+N");
   menu.PlacementTarget=list;menu.IsOpen=true;Pump(w);Check(!item.IsEnabled,"new-folder action unavailable before local destination");menu.IsOpen=false;
   Call(w,"SetDestination",parent);Pump(w);
   var picker=(OpenFolderDialog)Call(w,"BuildDestinationPicker",true)!;
   Check(picker.InitialDirectory==parent&&!picker.Multiselect&&picker.Title==LocalUiText.NewLocalFolderTitle,"exact synthetic parent and explicit system dialog");
   void Open(){
    menu.PlacementTarget=list;menu.IsOpen=true;Pump(w);
    Check(item.IsEnabled,"actual context action enabled");
    item.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));menu.IsOpen=false;Pump(w);
   }
   Open();
   Check(Destination(w)==parent&&!Directory.Exists(newPath)&&Directory.GetFileSystemEntries(parent).Length==1,"cancel retained destination and no created directory");
   MessageBox.Show(w,"Cancel phase PASS. Next: use the native New folder action and create YRL-local-folder in the displayed synthetic parent, then select that folder.","Synthetic folder fixture");
   Open();
   Check(Directory.Exists(newPath)&&Destination(w)==newPath,"native folder created and explicitly selected");
   Check(File.ReadAllText(existing)=="synthetic"&&Directory.GetFileSystemEntries(parent).Length==2,"existing file retained");
   Capture(w,"selected-new-folder",output);
   Call(w,"SetDestination",parent);Pump(w);Check(list.Items.Count==2,"new folder and preserved file present in local list");
   Capture(w,"parent-refreshed",output);
   Console.WriteLine($"NATIVE_LOCAL_FOLDER_PASS={checks}");
   MessageBox.Show(w,$"NATIVE_LOCAL_FOLDER_PASS={checks}\n{output}","Synthetic local folder fixture");
   w.Close();a.Shutdown();return 0;
  }catch(Exception e){Console.Error.WriteLine(e);MessageBox.Show(e.Message+"\n"+output,"Synthetic local folder FAIL");return 1;}
 }
}
