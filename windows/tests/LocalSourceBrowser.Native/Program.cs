// Existing local WPF window, synthetic directories only, no product startup or remote DLL.
using System.Reflection;
using System.Globalization;
using System.IO;
using System.Diagnostics;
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
 static string? Field(Window w,string name)=>(string?)w.GetType().GetField(name,F)!.GetValue(w);
 static void Pump(Window w){w.UpdateLayout();w.Dispatcher.Invoke(()=>{},DispatcherPriority.ApplicationIdle);}
 static void Capture(Window w,string name,string output){
  Pump(w);var root=(FrameworkElement)VisualTreeHelper.GetChild(w,0);var size=root.RenderSize;var dpi=VisualTreeHelper.GetDpi(root);var dw=new DrawingVisual();
  using(var dc=dw.RenderOpen()){var brush=new VisualBrush(root){ViewboxUnits=BrushMappingMode.Absolute,Viewbox=new Rect(size),ViewportUnits=BrushMappingMode.Absolute,Viewport=new Rect(size),Stretch=Stretch.Fill,AlignmentX=AlignmentX.Left,AlignmentY=AlignmentY.Top};dc.DrawRectangle(brush,null,new Rect(size));}
  var bmp=new RenderTargetBitmap((int)Math.Ceiling(size.Width*dpi.DpiScaleX),(int)Math.Ceiling(size.Height*dpi.DpiScaleY),96*dpi.DpiScaleX,96*dpi.DpiScaleY,PixelFormats.Pbgra32);bmp.Render(dw);var p=new PngBitmapEncoder();p.Frames.Add(BitmapFrame.Create(bmp));using var fs=File.Create(Path.Combine(output,name+".png"));p.Save(fs);Console.WriteLine($"CAPTURE {name} {bmp.PixelWidth}x{bmp.PixelHeight}");
 }
 [STAThread] public static int Main(string[] args){
  if(args.Length==4&&args[0]=="child")return Child(args[1],args[2],args[3]);
  string output=Path.Combine(Path.GetTempPath(),"BSI-WPF-LocalSource-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(output);using var log=new StreamWriter(Path.Combine(output,"fixture.log")){AutoFlush=true};Console.SetOut(log);Console.SetError(log);
  try{int phases=0;foreach(string lang in new[]{"en","ru"})foreach(string theme in new[]{"light","dark"}){
    string slot=Directory.CreateDirectory(Path.Combine(output,lang+"-"+theme)).FullName;
    var psi=new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true};foreach(string arg in new[]{Assembly.GetExecutingAssembly().Location,"child",lang,theme,slot})psi.ArgumentList.Add(arg);
    using var proc=Process.Start(psi)??throw new Exception("child start");var std=proc.StandardOutput.ReadToEndAsync();var err=proc.StandardError.ReadToEndAsync();if(!proc.WaitForExit(30000))throw new Exception("child timed out");
    string text=std.GetAwaiter().GetResult()+err.GetAwaiter().GetResult();File.WriteAllText(Path.Combine(slot,"run.log"),text);Console.WriteLine(text);if(proc.ExitCode!=0||!text.Contains("LOCAL_SOURCE_NATIVE_PASS=26"))throw new Exception(lang+" "+theme+" failed");phases++;
  }
  Console.WriteLine($"NATIVE_LOCAL_SOURCE_PHASES={phases}");MessageBox.Show($"NATIVE_LOCAL_SOURCE_PHASES={phases}\n{output}","Synthetic local navigation",MessageBoxButton.OK,MessageBoxImage.Information);return 0;
  }catch(Exception e){Console.Error.WriteLine(e);MessageBox.Show(e.Message+"\n"+output,"Synthetic local navigation FAIL");return 1;}
 }
 static int Child(string lang,string theme,string output){
  try{
   CultureInfo.CurrentCulture=CultureInfo.CurrentUICulture=CultureInfo.GetCultureInfo(lang=="en"?"en-US":"ru-RU");
   Check(!File.Exists(Path.Combine(AppContext.BaseDirectory,"yrl_windows.dll")),"remote native DLL absent");
   var a=new Application{ShutdownMode=ShutdownMode.OnExplicitShutdown};
   a.Resources.MergedDictionaries.Add(new ResourceDictionary{Source=new Uri("pack://application:,,,/Yrl.Client;component/"+(theme=="dark"?"NodeTheme.xaml":"NodeThemeLight.xaml"))});
   var root=Directory.CreateDirectory(Path.Combine(output,"root")).FullName;
   var child=Directory.CreateDirectory(Path.Combine(root,"Архив 😀")).FullName;
   var nested=Directory.CreateDirectory(Path.Combine(child,"nested")).FullName;
   var vanished=Directory.CreateDirectory(Path.Combine(root,"vanished")).FullName;
   var existing=Path.Combine(root,"preserve.txt");File.WriteAllText(existing,"synthetic");
   var w=new LocalFilesPreviewWindow();w.Show();Pump(w);
   var list=Control<ListView>(w,"DestinationFiles");var menu=list.ContextMenu;
   var open=menu.Items.OfType<MenuItem>().Single(m=>m.InputGestureText=="Enter");
   var up=menu.Items.OfType<MenuItem>().Single(m=>m.InputGestureText=="Alt+↑");
   var refresh=menu.Items.OfType<MenuItem>().Single(m=>m.InputGestureText=="F5");
   void ShowMenu(){menu.PlacementTarget=list;menu.IsOpen=true;Pump(w);}
   void CloseMenu(){menu.IsOpen=false;Pump(w);}
   void Choose(string name){list.SelectedItem=list.Items.Cast<object>().Single(x=>(string?)x.GetType().GetProperty("Name")?.GetValue(x)==name);Pump(w);}
   void Do(MenuItem m){ShowMenu();if(!m.IsEnabled)throw new Exception("disabled menu action");m.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));CloseMenu();}
   bool At(string path)=>Field(w,"_destination")==path&&Field(w,"_destinationRoot")==root;
   ShowMenu();Check(!open.IsEnabled&&!up.IsEnabled,"navigation disabled without explicit root");CloseMenu();
   Call(w,"SetDestination",root);Pump(w);Check(At(root),"explicit destination root");
   Choose("preserve.txt");ShowMenu();Check(!open.IsEnabled&&!up.IsEnabled,"file and parent of root actions disabled");CloseMenu();
   Choose("Архив 😀");Do(open);Check(At(child),"actual context opens Unicode direct child");
   Capture(w,"child",output);
   Do(refresh);Check(At(child),"refresh preserves original root");
   Choose("nested");Do(open);Check(At(nested),"nested child destination");
   Do(up);Check(At(child),"actual parent action");
   Do(up);Check(At(root),"parent returns explicit root");
   ShowMenu();Check(!up.IsEnabled,"cannot navigate above explicit root");CloseMenu();
   Choose("vanished");Directory.Delete(vanished);Do(open);
   Check(At(root)&&Control<TextBlock>(w,"StatusText").Text.Contains(LocalUiText.T("Предыдущий выбор сохранён","Previous selection retained")),"stale folder refused and previous selection retained");
   Do(refresh);Check(File.ReadAllText(existing)=="synthetic"&&list.Items.Count==2,"no file mutation and current list refreshed");
   Capture(w,"root",output);
   string srcRoot=Directory.CreateDirectory(Path.Combine(output,"source")).FullName;
   string srcChild=Directory.CreateDirectory(Path.Combine(srcRoot,"Исходники 😀")).FullName;
   string manual=Path.Combine(srcRoot,"manual.txt");File.WriteAllText(manual,"synthetic-source");
   File.WriteAllText(Path.Combine(srcChild,"inside.txt"),"synthetic-child");
   var sources=Control<ListView>(w,"LocalFiles");
   var srcPath=Control<TextBox>(w,"SourceFolderPath");
   var copy=Control<Button>(w,"CopyButton");
   var srcMenu=sources.ContextMenu;
   var srcOpen=srcMenu.Items.OfType<MenuItem>().Single(m=>m.InputGestureText=="Enter");
   var srcUp=srcMenu.Items.OfType<MenuItem>().Single(m=>m.InputGestureText=="Alt+↑");
   var srcRefresh=srcMenu.Items.OfType<MenuItem>().Single(m=>m.InputGestureText=="F5");
   Call(w,"SetSourceFolder",srcRoot);Pump(w);
   bool SourceAt(string path)=>Field(w,"_sourceFolder")==path&&Field(w,"_sourceRoot")==srcRoot;
   Check(SourceAt(srcRoot)&&srcPath.Visibility==Visibility.Visible&&srcPath.Text==srcRoot,"explicit source folder visible");
   Check(sources.SelectedItems.Count==0&&!copy.IsEnabled,"no implicit selection or copy");
   var picker=(OpenFolderDialog)Call(w,"BuildSourceFolderPicker")!;
   Check(picker.InitialDirectory==srcRoot&&picker.Title==LocalUiText.ChooseSourceFolderAccess&&!picker.Multiselect,"standard picker seeded with explicit local source");
   void SrcChoose(string name){sources.SelectedItem=sources.Items.Cast<object>().Single(x=>(string?)x.GetType().GetProperty("Name")?.GetValue(x)==name);Pump(w);}
   void SrcMenu(){srcMenu.PlacementTarget=sources;srcMenu.IsOpen=true;Pump(w);}
   void SrcClose(){srcMenu.IsOpen=false;Pump(w);}
   void SrcDo(MenuItem m){SrcMenu();if(!m.IsEnabled)throw new Exception("disabled source action");m.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));SrcClose();}
   SrcChoose("manual.txt");Check(copy.IsEnabled,"explicit eligible source file selection enables copy");
   SrcChoose("Исходники 😀");Check(!copy.IsEnabled,"directory excluded from file copy");
   SrcDo(srcOpen);Check(SourceAt(srcChild)&&sources.Items.Count==1&&sources.SelectedItems.Count==0&&!copy.IsEnabled,"actual source context opens child without implicit file selection");
   SrcDo(srcRefresh);Check(SourceAt(srcChild),"source refresh retains original root");
   SrcDo(srcUp);Check(SourceAt(srcRoot)&&sources.SelectedItems.Count==0,"source parent returns root without old selection");
   SrcMenu();Check(!srcUp.IsEnabled,"source root prevents parent traversal");SrcClose();
   void RowVisible(string name){
    Pump(w);sources.ScrollIntoView(sources.Items[0]);Pump(w);
    var row=sources.ItemContainerGenerator.ContainerFromIndex(0) as FrameworkElement;FrameworkElement? viewport=null;
    for(DependencyObject? v=row;v is not null;v=VisualTreeHelper.GetParent(v))if(v is ScrollContentPresenter sc){viewport=sc;break;}
    bool ok=false;if(row is not null&&viewport is not null&&row.IsVisible&&viewport.IsVisible){var rb=row.TransformToAncestor(viewport).TransformBounds(new Rect(row.RenderSize));ok=rb.Top>=-1&&rb.Bottom<=viewport.ActualHeight+1&&rb.Width>0&&viewport.ActualWidth>0;}
    if(!ok)Capture(w,"negative-"+name,output);Check(ok,name+" first source row visible");
   }
   (w.Content as FrameworkElement)!.LayoutTransform=new ScaleTransform(1.5,1.5);
   w.Width=980;w.Height=590;RowVisible("source150");Capture(w,"source150",output);
   w.Width=720;w.Height=440;RowVisible("source150-min");Capture(w,"source150-min",output);
   Call(w,"SetSources",(object)new[]{manual});Pump(w);
   Check(Field(w,"_sourceRoot")==null&&Field(w,"_sourceFolder")==null&&srcPath.Visibility==Visibility.Collapsed&&sources.SelectedItems.Count==1,"manual selection exits folder mode");
   Control<Button>(w,"ClearButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));Pump(w);
   Check(sources.Items.Count==0&&!copy.IsEnabled,"clear removes source selection");
   Check(File.ReadAllText(manual)=="synthetic-source"&&Directory.GetFileSystemEntries(root).Length==2,"no source or destination mutation");
   w.Close();a.Shutdown();Console.WriteLine($"LOCAL_SOURCE_NATIVE_PASS={checks}");return 0;
  }catch(Exception e){Console.Error.WriteLine(e);return 1;}
 }
}
