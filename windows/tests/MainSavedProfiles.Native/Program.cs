// Native regression of the existing main WPF application and its saved-profile dialog.
// Local synthetic store, no native DLL, no remote access. The only Win32 messages
// are to the fixture's own verified process-owned confirmation buttons.
using System.Reflection;
using System.Globalization;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Yrl.Client;

internal static class Program
{
 static int checks;
 static void Check(bool ok,string name){if(!ok)throw new Exception(name);checks++;Console.WriteLine("PASS "+name);}
 static T C<T>(Window w,string n) where T:class=>w.FindName(n) as T??throw new Exception("missing control "+n);
 static object? Call(Window w,string n,params object[] args)=>w.GetType().GetMethod(n,BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(w,args);
 static void Pump(Window w){w.UpdateLayout();w.Dispatcher.Invoke(()=>{},DispatcherPriority.ApplicationIdle);}
 static void Capture(Window w,string name,string output){Pump(w);var root=VisualTreeHelper.GetChild(w,0) as FrameworkElement??throw new Exception("root missing");var size=root.RenderSize;var dpi=VisualTreeHelper.GetDpi(root);var dw=new DrawingVisual();using(var dc=dw.RenderOpen()){var brush=new VisualBrush(root){ViewboxUnits=BrushMappingMode.Absolute,Viewbox=new Rect(size),ViewportUnits=BrushMappingMode.Absolute,Viewport=new Rect(size),Stretch=Stretch.Fill,AlignmentX=AlignmentX.Left,AlignmentY=AlignmentY.Top};dc.DrawRectangle(brush,null,new Rect(size));}var bmp=new RenderTargetBitmap((int)Math.Ceiling(size.Width*dpi.DpiScaleX),(int)Math.Ceiling(size.Height*dpi.DpiScaleY),96*dpi.DpiScaleX,96*dpi.DpiScaleY,PixelFormats.Pbgra32);bmp.Render(dw);var png=new PngBitmapEncoder();png.Frames.Add(BitmapFrame.Create(bmp));using var fs=File.Create(Path.Combine(output,name+".png"));png.Save(fs);Console.WriteLine($"CAPTURE {name} {bmp.PixelWidth}x{bmp.PixelHeight}");}
 [DllImport("user32",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern IntPtr FindWindowW(string cls,string title);
 [DllImport("user32")] static extern uint GetWindowThreadProcessId(IntPtr handle,out uint pid);
 [DllImport("user32")] static extern IntPtr GetDlgItem(IntPtr dialog,int id);
 [DllImport("user32",CharSet=CharSet.Unicode,ExactSpelling=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool PostMessageW(IntPtr handle,uint msg,IntPtr wp,IntPtr lp);
 static void Confirm(Window dialog,int id,Action? before=null,string actionButton="ApplyButton"){
  string title=dialog.Title;var task=Task.Run(()=>{
   var deadline=DateTime.UtcNow.AddSeconds(12);
   while(DateTime.UtcNow<deadline){var h=FindWindowW("#32770",title);if(h!=IntPtr.Zero&&GetWindowThreadProcessId(h,out var pid)!=0&&pid==Environment.ProcessId){
       var b=GetDlgItem(h,id);if(b!=IntPtr.Zero&&GetWindowThreadProcessId(b,out var child)!=0&&child==pid){before?.Invoke();return PostMessageW(b,0xF5,IntPtr.Zero,IntPtr.Zero);}}
    Thread.Sleep(40);}
   return false;
  });
  C<Button>(dialog,actionButton).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
  Check(task.GetAwaiter().GetResult(),"actual process-owned confirmation answered");
 }
 [STAThread] public static int Main(string[] args){
  if(args.Length==4&&args[0]=="child")return Child(args[1],args[2],args[3]);
  string output=Path.Combine(Path.GetTempPath(),"BSI-WPF-MainSavedProfiles-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(output);using var log=new StreamWriter(Path.Combine(output,"fixture.log")){AutoFlush=true};Console.SetOut(log);Console.SetError(log);
  try{int phases=0;foreach(string lang in new[]{"en","ru"})foreach(string theme in new[]{"light","dark"}){
    string slot=Directory.CreateDirectory(Path.Combine(output,lang+"-"+theme)).FullName;
    var psi=new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true};foreach(string arg in new[]{Assembly.GetExecutingAssembly().Location,"child",lang,theme,slot})psi.ArgumentList.Add(arg);
    using var proc=Process.Start(psi)??throw new Exception("child start");var stdout=proc.StandardOutput.ReadToEndAsync();var stderr=proc.StandardError.ReadToEndAsync();if(!proc.WaitForExit(60000))throw new Exception("child timed out");var text=stdout.GetAwaiter().GetResult()+stderr.GetAwaiter().GetResult();File.WriteAllText(Path.Combine(slot,"run.log"),text);Console.WriteLine(text);if(proc.ExitCode!=0||!text.Contains("MAIN_SAVED_PROFILES_PASS=23"))throw new Exception(lang+" "+theme+" failed");phases++;
  }Console.WriteLine($"NATIVE_MAIN_SAVED_PROFILES_PHASES={phases}");MessageBox.Show($"NATIVE_MAIN_SAVED_PROFILES_PHASES={phases}\n{output}","Synthetic main saved profiles",MessageBoxButton.OK,MessageBoxImage.Information);return 0;}
  catch(Exception e){Console.Error.WriteLine(e);MessageBox.Show(e.Message+"\n"+output,"Synthetic main saved profiles FAIL");return 1;}
 }
 static int Child(string lang,string theme,string output){
  Check(!File.Exists(Path.Combine(AppContext.BaseDirectory,"yrl_windows.dll")),"native DLL intentionally absent");
  CultureInfo.CurrentUICulture=CultureInfo.GetCultureInfo(lang=="en"?"en-US":"ru-RU");CultureInfo.DefaultThreadCurrentUICulture=CultureInfo.CurrentUICulture;Environment.SetEnvironmentVariable("YRL_THEME",theme);
  var assembly=typeof(App).Assembly;var prefType=assembly.GetType("Yrl.Client.UiPreferenceStore")!;var pref=Activator.CreateInstance(prefType,BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic,null,new object[]{Path.Combine(output,"prefs","ui-preferences.json")},null)!;
  var app=(App)Activator.CreateInstance(typeof(App),BindingFlags.Instance|BindingFlags.NonPublic,null,new[]{pref},null)!;app.ShutdownMode=ShutdownMode.OnExplicitShutdown;
  var timer=new DispatcherTimer(DispatcherPriority.Background){Interval=TimeSpan.FromMilliseconds(50)};var timeout=DateTime.UtcNow.AddSeconds(20);
  timer.Tick+=(_,_)=>{var main=app.MainWindow as MainWindow;if(main is null||C<Grid>(main,"ClientView").Visibility!=Visibility.Visible){if(DateTime.UtcNow>=timeout){timer.Stop();Console.Error.WriteLine("main startup timeout");app.Shutdown(1);}return;}timer.Stop();int exit=1;
   try{
    var status=C<TextBlock>(main,"Status");string startStatus=status.Text;
    Check(!C<Button>(main,"ConnectButton").IsEnabled&&string.IsNullOrEmpty(C<TextBox>(main,"DeviceKey").Text)&&!string.IsNullOrWhiteSpace(startStatus),"real main disables connection with missing component");
    string path=Path.Combine(output,"profiles","profile-metadata.json");var storeType=assembly.GetType("Yrl.Client.ProfileMetadataStore")!;var store=Activator.CreateInstance(storeType,BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic,null,new object[]{path},null)!;
    var original=new[]{"old.example","12","0","0",new string('1',64),new string('2',64),"synthetic-account"};string[] fields={"Host","TcpPort","UdpPort","SpaPort","GatePin","ExecutorPin","Account"};
    for(int i=0;i<fields.Length;i++)C<TextBox>(main,fields[i]).Text=original[i];C<PasswordBox>(main,"Password").Password="synthetic-password";
    bool SameOriginal()=>fields.Select(n=>C<TextBox>(main,n).Text).SequenceEqual(original)&&C<PasswordBox>(main,"Password").Password=="synthetic-password";
    var dlg=(LocalProfileLabelsWindow)Call(main,"CreateLocalProfileLabelsWindow",store)!;dlg.Show();Pump(dlg);
    Check(dlg.Owner==main&&!File.Exists(path)&&!C<Button>(dlg,"ApplyButton").IsEnabled,"actual main opens local explicit profile editor");
    C<TextBox>(dlg,"LabelName").Text="Лаборатория";C<Button>(dlg,"FavoriteButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));C<Expander>(dlg,"RouteExpander").IsExpanded=true;C<CheckBox>(dlg,"RouteEnabled").IsChecked=true;
    C<TextBox>(dlg,"RouteHost").Text="new.example";C<TextBox>(dlg,"RouteTcp").Text="2222";C<TextBox>(dlg,"RouteUdp").Text="";C<TextBox>(dlg,"RouteSpa").Text="9";C<Button>(dlg,"SaveButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));Pump(dlg);
    var raw=File.ReadAllText(path);using(var doc=JsonDocument.Parse(raw)){var item=doc.RootElement.GetProperty("entries")[0];Check(doc.RootElement.GetProperty("version").GetInt32()==2&&item.GetProperty("favorite").GetBoolean()&&item.GetProperty("route").GetProperty("host").GetString()=="new.example"&&!raw.Contains("synthetic-password")&&!raw.Contains("synthetic-account")&&!raw.Contains(new string('1',64)),"stored explicit nonsecret route and favorite only");}
    Check(SameOriginal()&&C<Button>(dlg,"ApplyButton").IsEnabled,"saving does not change current form");
    C<ScrollViewer>(dlg,"LabelScroll").ScrollToEnd();Pump(dlg);Capture(dlg,"saved-address",output);
    Confirm(dlg,7);Check(dlg.IsVisible&&SameOriginal(),"declining leaves current form unchanged");
    var busy=typeof(MainWindow).GetField("_busy",BindingFlags.Instance|BindingFlags.NonPublic)!;busy.SetValue(main,true);Confirm(dlg,6);busy.SetValue(main,false);Check(dlg.IsVisible&&SameOriginal(),"busy state refuses applying an address");
    // External change in the synthetic store while the modal confirmation is open.
    Confirm(dlg,6,()=>File.WriteAllText(path,raw.Replace("new.example","other.example")));
    Check(dlg.IsVisible&&SameOriginal(),"changed stored profile not applied after confirmation");dlg.Close();
    dlg=(LocalProfileLabelsWindow)Call(main,"CreateLocalProfileLabelsWindow",store)!;dlg.Show();C<ListView>(dlg,"Rows").SelectedIndex=0;Pump(dlg);
    Check(C<TextBox>(dlg,"RouteHost").Text=="other.example"&&C<Button>(dlg,"ApplyButton").IsEnabled,"fresh editor sees updated draft");
    Confirm(dlg,6);
    Check(!dlg.IsVisible&&fields.Select(n=>C<TextBox>(main,n).Text).SequenceEqual(new[]{"other.example","2222","0","9","","",""})&&C<PasswordBox>(main,"Password").Password=="","only confirmed address populated; former pins and credentials cleared");
    Check(!C<Button>(main,"ConnectButton").IsEnabled&&status.Text==startStatus&&C<TextBlock>(main,"ProfileDraftNotice").Visibility==Visibility.Visible,"missing component remains truthful and no connection enabled");
    C<ScrollViewer>(main,"ClientScroll").ScrollToVerticalOffset(240);Pump(main);Capture(main,"address-applied",output);
    // Synthetic local accepted-result metadata only; never invoke Connect.
    string id;using(var doc=JsonDocument.Parse(File.ReadAllBytes(path)))id=doc.RootElement.GetProperty("entries")[0].GetProperty("id").GetString()!;
    var routeType=assembly.GetType("Yrl.Client.SavedRouteDraft")!;var route=routeType.GetMethod("Parse",BindingFlags.Static|BindingFlags.NonPublic)!.Invoke(null,new object[]{"other.example","2222","","9"})!;
    var record=typeof(MainWindow).GetMethod("RecordAcceptedHistory",BindingFlags.Static|BindingFlags.NonPublic)!;
    Check((bool)record.Invoke(null,new object[]{store,id,route,1700000000000L})!,"synthetic local accepted-result metadata retained");
    string withHistory=File.ReadAllText(path);using(var doc=JsonDocument.Parse(withHistory)){var h=doc.RootElement.GetProperty("history")[0];Check(doc.RootElement.GetProperty("version").GetInt32()==3&&h.EnumerateObject().Select(x=>x.Name).Order().SequenceEqual(new[]{"profile_id","time"})&&h.GetProperty("profile_id").GetString()==id&&!h.GetRawText().Contains("other.example"),"history is opaque id and time only");}
    using(var locked=new FileStream(Path.Combine(Path.GetDirectoryName(path)!,".profile-metadata.lock"),FileMode.Open,FileAccess.ReadWrite,FileShare.None)){Check(!(bool)record.Invoke(null,new object[]{store,id,route,1700000000001L})!&&File.ReadAllText(path)==withHistory,"history write failure preserves previous data");}
    var history=(LocalHistoryWindow)Call(main,"CreateLocalHistoryWindow",store)!;history.Show();Pump(history);
    Check(C<ListView>(history,"Rows").Items.Count==1&&((LocalHistoryWindow.Row)C<ListView>(history,"Rows").Items[0]).Name=="Лаборатория","actual main history displays local profile label");Capture(history,"history",output);
    Confirm(history,7,null,"ClearButton");Check(File.ReadAllText(path)==withHistory,"declining history clear retains data");
    Confirm(history,6,null,"ClearButton");using(var doc=JsonDocument.Parse(File.ReadAllBytes(path)))Check(!doc.RootElement.TryGetProperty("history",out _)&&doc.RootElement.GetProperty("entries").GetArrayLength()==1&&C<ListView>(history,"Rows").Items.Count==0&&status.Text==startStatus&&!C<Button>(main,"ConnectButton").IsEnabled,"explicit history clear preserves saved address and disabled connection");history.Close();
    Console.WriteLine($"MAIN_SAVED_PROFILES_PASS={checks}");exit=0;
   }catch(Exception e){Console.Error.WriteLine(e);}finally{main.Close();app.Shutdown(exit);}
  };timer.Start();return app.Run();
 }
}
