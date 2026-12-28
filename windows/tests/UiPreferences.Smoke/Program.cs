using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Globalization;
using Yrl.Client;
int count=0;void Check(bool ok,string name){if(!ok)throw new Exception(name);count++;}
string root=Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),"yrl-ui-preferences-"+Guid.NewGuid().ToString("N"))).FullName;
try{
 string directory=Path.Combine(root,"app");string path=Path.Combine(directory,"ui-preferences.json");var store=new UiPreferenceStore(path);
 Check(store.Load()==new UiPreferences()&&!Directory.Exists(directory),"missing settings no creation");
 store.Save(new("en","light"));Check(store.Load()==new UiPreferences("en","light"),"roundtrip");
 using(var doc=JsonDocument.Parse(File.ReadAllBytes(path)))Check(doc.RootElement.EnumerateObject().Select(x=>x.Name).Order().SequenceEqual(new[]{"language","theme","version"}),"only nonsecret fields");
 var session=new UiPreferenceSession(store);session.Save(new("ru","dark"));Check(session.Startup==new UiPreferences("en","light")&&session.Saved==new UiPreferences("ru","dark")&&new UiPreferenceSession(store).Startup==new UiPreferences("ru","dark"),"pending applies only on new session");
 Check(!Directory.EnumerateFiles(directory,".yrl-ui-*").Any(),"no stage remainder");
 bool refused=false;try{_=new UiPreferences("unexpected","light");}catch(UiPreferenceError){refused=true;}Check(refused,"invalid enum");
 foreach(var raw in new[]{"{\"version\":1,\"language\":\"en\",\"theme\":\"light\",\"password\":\"fixture\"}","{\"version\":1,\"language\":\"en\",\"language\":\"ru\",\"theme\":\"light\"}","{\"version\":true,\"language\":\"en\",\"theme\":\"light\"}",new string('x',4097)}){File.WriteAllText(path,raw);var bad=new UiPreferenceSession(store);if(!bad.LoadFailed||bad.Startup!=new UiPreferences()||File.ReadAllText(path)!=raw)throw new Exception("invalid settings not preserved");}Check(true,"reject unknown duplicate invalid and oversized settings without automatic overwrite");
 store.Save(new("ru","dark"));Check(store.Load()==new UiPreferences("ru","dark"),"explicit save after invalid data");
 Check(new UiPreferences().ResolveTheme("LIGHT")=="light"&&new UiPreferences().ResolveTheme(null)=="dark"&&new UiPreferences("ru","dark").ResolveTheme("light")=="dark","default/explicit theme priority");
 string outside=Path.Combine(root,"outside");File.WriteAllText(outside,"preserve");string link=Path.Combine(directory,"linked.json");if(!OperatingSystem.IsWindows()){File.CreateSymbolicLink(link,outside);var linked=new UiPreferenceStore(link);refused=false;try{linked.Save(new());}catch(UiPreferenceError){refused=true;}if(!refused||File.ReadAllText(outside)!="preserve"||(File.GetAttributes(link)&FileAttributes.ReparsePoint)==0)throw new Exception("linked target changed");Console.WriteLine("UI_PREFS_LINK_REFUSAL_PASS=1");}else Console.WriteLine("UI_PREFS_LINK_REFUSAL_SKIPPED=requires explicit symlink fixture");
 Console.WriteLine($"UI_PREFERENCES_PASS={count}");
}finally{Directory.Delete(root,true);}
