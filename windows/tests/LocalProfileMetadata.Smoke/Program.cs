using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Yrl.Client;
int count=0;void Check(bool ok,string name){if(!ok)throw new Exception(name);count++;}
bool Refused(Action run){try{run();return false;}catch(ProfileMetadataError){return true;}}
string root=Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),"yrl-profile-labels-"+Guid.NewGuid().ToString("N"))).FullName;
try{
 string directory=Path.Combine(root,"app");string path=Path.Combine(directory,"profile-metadata.json");var store=new ProfileMetadataStore(path);
 var a=new ProfileLabel(new string('0',32),"Лаборатория",true);var b=new ProfileLabel(new string('1',32),"Desktop",false);var first=new ProfileLabelBook(new[]{a,b});
 var accent=new ProfileLabel(new string('2',32),"Cafe\u0301",false);var filtered=new ProfileLabelBook(new[]{b,accent,a});
 Check(filtered.Visible("ЛАБ",true).SequenceEqual(new[]{a})&&filtered.Visible("CAFÉ",false).SequenceEqual(new[]{accent}),"Unicode normalized local label search");
 Check(filtered.Visible("desktop",true).Length==0&&filtered.Visible("",false).First()==a&&filtered.Entries.SequenceEqual(new[]{b,accent,a}),"favorites partition and immutable book");
 Check(store.Load().Entries.Count==0&&!Directory.Exists(directory),"missing file does not create directory");
 store.Save(first,new());Check(store.Load().Same(first)&&store.Load().Favorites().SequenceEqual(new[]{a}),"roundtrip favorites");
 using(var doc=JsonDocument.Parse(File.ReadAllBytes(path))){var o=doc.RootElement;Check(o.EnumerateObject().Select(x=>x.Name).Order().SequenceEqual(new[]{"entries","version"})&&o.GetProperty("entries")[0].EnumerateObject().Select(x=>x.Name).Order().SequenceEqual(new[]{"favorite","id","name"}),"only labels and opaque ids");}
 Check(Refused(()=>new ProfileLabel("bad","name"))&&Refused(()=>new ProfileLabel(new string('0',32),"bad\nname"))&&Refused(()=>new ProfileLabel(new string('0',32),""))&&Refused(()=>new ProfileLabelBook(new[]{a,a})),"invalid values or duplicates");
 Check(Refused(()=>store.Save(new(),new()))&&store.Load().Same(first),"stale expected state refused");
 using(var locked=new FileStream(Path.Combine(directory,".profile-metadata.lock"),FileMode.Open,FileAccess.ReadWrite,FileShare.None)){Check(Refused(()=>store.Save(new(),first)),"parallel write lock refused");}
 store.Save(new(new[]{b}),first);Check(store.Load().Same(new(new[]{b}))&&!Directory.EnumerateFiles(directory,".yrl-profile-*").Any(),"explicit replacement no stage remainder");
 var route=SavedRouteDraft.Parse("NODE.Example.","02222","","9");
 Check(route.Host=="node.example."&&route.Tcp==2222&&route.Udp is null&&route.Spa==9&&!route.ToString().Contains("node.example"),"validated local address draft with private representation");
 var legacy=new ProfileLabelBook(new[]{b});var named=new ProfileLabel(new string('3',32),"Профиль",true,route);var combined=new ProfileLabelBook(new[]{b,named});
 store.Save(combined,legacy);Check(store.Load().Same(combined)&&store.Load().Entries[0].Route is null,"version two keeps version one label and saved draft");
 using(var doc=JsonDocument.Parse(File.ReadAllBytes(path))){var o=doc.RootElement;var e=o.GetProperty("entries")[1];Check(o.GetProperty("version").GetInt32()==2&&e.GetProperty("route").EnumerateObject().Select(x=>x.Name).Order().SequenceEqual(new[]{"host","spa","tcp","udp"}),"only explicit nonsecret host and ports");}
 Check(Refused(()=>SavedRouteDraft.Parse("ssh://node.example","2222","",""))&&Refused(()=>SavedRouteDraft.Parse("127.1","2222","",""))&&Refused(()=>SavedRouteDraft.Parse("node.example","0","",""))&&Refused(()=>SavedRouteDraft.Parse("node.example","2222","0","")),"invalid draft refused without connection");
 store.Save(legacy,combined);Check(store.Load().Same(legacy)&&JsonDocument.Parse(File.ReadAllBytes(path)).RootElement.GetProperty("version").GetInt32()==1,"explicit removal of last draft preserves label format");
 store.Save(combined,legacy);var withHistory=combined.Record(named.Id,route,1700000000000L);
 Check(withHistory.History.SequenceEqual(new[]{new ProfileHistoryEvent(named.Id,1700000000000L)})&&withHistory.HistoryName(withHistory.History[0])==named.Name,"local accepted profile history");
 store.Save(withHistory,combined);Check(store.Load().Same(withHistory),"version three local history roundtrip");
 using(var doc=JsonDocument.Parse(File.ReadAllBytes(path))){var o=doc.RootElement;Check(o.GetProperty("version").GetInt32()==3&&o.GetProperty("history")[0].EnumerateObject().Select(x=>x.Name).Order().SequenceEqual(new[]{"profile_id","time"})&&!o.GetProperty("history").GetRawText().Contains("node.example"),"history has only opaque id and time");}
 var bounded=withHistory;for(int i=1;i<=40;i++)bounded=bounded.Record(named.Id,route,1700000000000L+i);Check(bounded.History.Count==32&&bounded.History[0].Time==1700000000009L,"bounded history without duplicates of profile data");
 var manual=withHistory.Record(named.Id,SavedRouteDraft.Parse("other.example","2222","","9"),1700000000001L);Check(manual.History.Last().ProfileId is null&&withHistory.WithEntries(new[]{b}).HistoryName(withHistory.History[0]) is null,"stale or removed draft not misattributed");
 Check(Refused(()=>new ProfileHistoryEvent("bad",1))&&Refused(()=>new ProfileHistoryEvent(null,0)),"invalid events refused");
 store.Save(withHistory.WithHistory(Array.Empty<ProfileHistoryEvent>()),withHistory);Check(store.Load().Same(combined),"clearing history preserves profiles");store.Save(legacy,combined);
 string raw="{\"version\":1,\"entries\":[{\"id\":\"00000000000000000000000000000000\",\"name\":\"fixture\",\"favorite\":true,\"password\":\"synthetic\"}]}";File.WriteAllText(path,raw);
 Check(Refused(()=>store.Load())&&Refused(()=>store.Save(new(),new()))&&File.ReadAllText(path)==raw,"unknown field preserved and rejected");

 // Linux canonical hex and historical .NET dotted spellings describe the same IPv6 bits.
 var addresses = new (string Linux, string Windows)[] {
     ("::ffff:c000:201", "::ffff:192.0.2.1"),
     ("::c000:201", "::192.0.2.1"),
     ("::ffff:0:c000:201", "::ffff:0:192.0.2.1"),
     ("2001:db8::5efe:c000:201", "2001:db8::5efe:192.0.2.1"),
     ("1::2:0:5efe:0:0", "1::2:0:5efe:0.0.0.0"),
     ("::ffff:0:1", "::ffff:0:1"),
     ("2001:db8::1:0:0:1", "2001:db8::1:0:0:1"),
 };
 byte[] AddressBook(IEnumerable<string> hosts)=>JsonSerializer.SerializeToUtf8Bytes(new {
     version=3, entries=hosts.Select((host,i)=>new {
         id=i.ToString("x32"), name="Профиль 🧪", favorite=true,
         route=new {host, tcp=2222, udp=(int?)null, spa=9}
     }), history=new[]{new {profile_id=new string('0',32), time=1700000000000L}}
 });
 byte[] linuxBook=AddressBook(addresses.Select(a=>a.Linux));
 byte[] windowsBook=AddressBook(addresses.Select(a=>a.Windows));
 File.WriteAllBytes(path,linuxBook);
 var imported=store.Load();
 File.WriteAllBytes(path,windowsBook);
 Check(store.Load().Same(imported)&&File.ReadAllBytes(path).SequenceEqual(windowsBook),"Linux and legacy Windows IPv6 books load identically without rewriting");
 store.Save(imported,imported);
 Check(File.ReadAllBytes(path).SequenceEqual(linuxBook)&&addresses.All(a=>SavedRouteDraft.Parse(a.Windows,"2222","","9").Host==a.Linux),"Explicit save and address entry use portable IPv6");
 foreach(string invalid in new[]{"::FFFF:192.0.2.1","::ffff:192.000.2.1","[::ffff:192.0.2.1]","::ffff:192.0.2.1%eth0","2001:db8::192.0.2.1","::ffff:0.0.0.1"}){
     byte[] invalidBook=AddressBook(new[]{invalid});
     File.WriteAllBytes(path,invalidBook);
     if(!Refused(()=>store.Load())||!Refused(()=>store.Save(imported,new()))||!File.ReadAllBytes(path).SequenceEqual(invalidBook))
         throw new Exception("Invalid persisted IPv6 spelling must be refused and preserved");
 }

 // Every individually supported label, route and history count fits the serialized store.
 var maxHost=string.Join(".",new[]{new string('a',63),new string('b',63),new string('c',63),new string('d',61)})+".";
 var maxRoute=new SavedRouteDraft(maxHost,65535,65535,65535);
 var maxName=string.Concat(Enumerable.Repeat("\U0001F600",64));
 var fullEntries=Enumerable.Range(0,32).Select(i=>new ProfileLabel(i.ToString("x32"),maxName,true,maxRoute)).ToArray();
 var fullHistory=fullEntries.Select(e=>new ProfileHistoryEvent(e.Id,253402300799999)).ToArray();
 var full=new ProfileLabelBook(fullEntries,fullHistory);
 var fullPayload=JsonSerializer.SerializeToUtf8Bytes(new{version=3,entries=fullEntries.Select(e=>new{id=e.Id,name=e.Name,favorite=e.Favorite,route=new{host=maxRoute.Host,tcp=maxRoute.Tcp,udp=maxRoute.Udp,spa=maxRoute.Spa}}),history=fullHistory.Select(e=>new{profile_id=e.ProfileId,time=e.Time})});
 Console.WriteLine($"PROFILE_MAX_VALID_SERIALIZED_BYTES={fullPayload.Length}");
 string fullPath=Path.Combine(directory,"full.json");var fullStore=new ProfileMetadataStore(fullPath);
 fullStore.Save(first,new());byte[] oldBytes=File.ReadAllBytes(fullPath);
 try{fullStore.Save(full,first);}catch(ProfileMetadataError){
     if(!File.ReadAllBytes(fullPath).SequenceEqual(oldBytes)||!fullStore.Load().Same(first)||Directory.EnumerateFiles(directory,".yrl-profile-*").Any())
         throw new Exception("capacity refusal failed to preserve previous state");
     Console.WriteLine("PROFILE_VALID_CAPACITY_REFUSED_PREVIOUS_BYTES_PRESERVED=1");
     throw;
 }
 Check(fullStore.Load().Same(full)&&File.ReadAllBytes(fullPath).SequenceEqual(fullPayload)&&fullPayload.Length>16384&&fullPayload.Length<65536,"maximum supported Unicode profile book roundtrip");
 // Use syntactically valid padded JSON, so the boundary test tests size, not parse failure.
 string empty="{\"version\":1,\"entries\":[]}";
 string atLimit=empty+new string(' ',65536-empty.Length);
 File.WriteAllText(path,atLimit);
 Check(new FileInfo(path).Length==65536&&store.Load().Entries.Count==0,"valid content at exact storage ceiling");
 File.AppendAllText(path," ");
 byte[] oversized=File.ReadAllBytes(path);
 Check(oversized.Length==65537&&Refused(()=>store.Load())&&Refused(()=>store.Save(new(),new()))&&File.ReadAllBytes(path).SequenceEqual(oversized),"oversized valid content refused and preserved");
 if(!OperatingSystem.IsWindows()){string outside=Path.Combine(root,"outside");File.WriteAllText(outside,"preserve");string link=Path.Combine(directory,"linked.json");File.CreateSymbolicLink(link,outside);var linked=new ProfileMetadataStore(link);if(!Refused(()=>linked.Load())||!Refused(()=>linked.Save(new(),new()))||File.ReadAllText(outside)!="preserve")throw new Exception("symlink refusal");Console.WriteLine("PROFILE_LABEL_LINK_PASS=1");}
 else {Console.WriteLine("PROFILE_LABEL_LINK_SKIPPED=requires explicit symlink fixture");}
 Console.WriteLine($"LOCAL_PROFILE_METADATA_PASS={count}");
}finally{Directory.Delete(root,true);}
