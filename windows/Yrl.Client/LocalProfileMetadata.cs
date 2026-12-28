using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Yrl.Client;

// Explicit local address drafts and labels; never store pins, credentials or identity paths.
internal sealed class ProfileMetadataError(string message):IOException(message);
internal sealed record SavedRouteDraft
{
    internal string Host {get;}
    internal ushort Tcp {get;}
    internal ushort? Udp {get;}
    internal ushort? Spa {get;}
    private static string CanonicalHost(string raw, out string? legacyHost)
    {
        legacyHost = null;
        var host=raw.Trim();if(host.StartsWith("[")&&host.EndsWith("]")&&host.Contains(':'))host=host[1..^1];
        if(host.Contains(':')){
            if(!host.Contains('%')&&IPAddress.TryParse(host,out var ip)&&ip.AddressFamily==AddressFamily.InterNetworkV6)
            {
                string formatted = ip.ToString();
                if (!formatted.Contains('.')) return formatted;
                legacyHost = formatted;
                return FormatIPv6Hex(ip.GetAddressBytes());
            }
            throw new ProfileMetadataError("invalid saved address");
        }
        var labels=host.TrimEnd('.').Split('.');
        if(labels.All(x=>Regex.IsMatch(x,@"\A[0-9]+\z"))){
            if(host.EndsWith('.')||labels.Length!=4||labels.Any(x=>x.Length>3||x.Length>1&&x[0]=='0'||!byte.TryParse(x,NumberStyles.None,CultureInfo.InvariantCulture,out _)))throw new ProfileMetadataError("invalid saved address");
            return host;
        }
        if(host.TrimEnd('.').Length is <1 or >253||host.EndsWith("..")||labels.Any(x=>!Regex.IsMatch(x,@"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z")))throw new ProfileMetadataError("invalid saved address");
        return host.ToLowerInvariant();
    }
    private static string FormatIPv6Hex(byte[] address)
    {
        var groups = new string[8];
        int zeroStart = 0, zeroLength = 1, runLength = 0;
        for (int i = 0; i < groups.Length; i++)
        {
            ushort group = BinaryPrimitives.ReadUInt16BigEndian(address.AsSpan(i * 2));
            groups[i] = group.ToString("x", CultureInfo.InvariantCulture);
            runLength = group == 0 ? runLength + 1 : 0;
            if (runLength > zeroLength)
            {
                zeroStart = i - runLength + 1;
                zeroLength = runLength;
            }
        }
        if (zeroLength == 1) return string.Join(":", groups);
        return string.Join(":", groups[..zeroStart]) + "::" + string.Join(":", groups[(zeroStart + zeroLength)..]);
    }
    private static ushort? Port(string raw,bool optional)
    {
        string v=raw.Trim();if(optional&&v.Length==0)return null;
        if(!Regex.IsMatch(v,@"\A[0-9]{1,5}\z")||!ushort.TryParse(v,NumberStyles.None,CultureInfo.InvariantCulture,out ushort p)||p==0)throw new ProfileMetadataError("invalid saved port");return p;
    }
    internal SavedRouteDraft(string host,ushort tcp,ushort? udp,ushort? spa)
    {
        if (host is null || tcp == 0 || udp == 0 || spa == 0)
            throw new ProfileMetadataError("invalid saved address or ports");
        string canonical = CanonicalHost(host, out var legacyHost);
        if (host != canonical && host != legacyHost)
            throw new ProfileMetadataError("invalid saved address or ports");
        Host=canonical;Tcp=tcp;Udp=udp;Spa=spa;
    }
    internal static SavedRouteDraft Parse(string host,string tcp,string udp,string spa)=>new(CanonicalHost(host, out _),Port(tcp,false)!.Value,Port(udp,true),Port(spa,true));
    public override string ToString()=>"SavedRouteDraft";
}
internal sealed record ProfileLabel
{
    internal string Id {get;}
    internal string Name {get;}
    internal bool Favorite {get;}
    internal SavedRouteDraft? Route {get;}
    internal ProfileLabel(string id,string name,bool favorite=false,SavedRouteDraft? route=null)
    {
        if(id is null||name is null||!Regex.IsMatch(id,"^[0-9a-f]{32}$")||id.Length!=32||name.Trim()!=name)
            throw new ProfileMetadataError("invalid profile label");
        try{_ = new UTF8Encoding(false,true).GetByteCount(name);}catch(EncoderFallbackException){throw new ProfileMetadataError("invalid profile label");}
        var runes=name.EnumerateRunes().ToArray();
        if(runes.Length is <1 or >64||runes.Any(r=>Rune.GetUnicodeCategory(r) is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned))
            throw new ProfileMetadataError("invalid profile label");
        Id=id;Name=name;Favorite=favorite;Route=route;
    }
}
internal sealed record ProfileHistoryEvent
{
    internal string? ProfileId {get;}
    internal long Time {get;}
    internal ProfileHistoryEvent(string? profileId,long time)
    {
        if(profileId is not null&&(profileId.Length!=32||!Regex.IsMatch(profileId,@"\A[0-9a-f]{32}\z"))||time is <1 or >253402300799999)throw new ProfileMetadataError("invalid connection history");
        ProfileId=profileId;Time=time;
    }
}
internal sealed class ProfileLabelBook
{
    internal IReadOnlyList<ProfileLabel> Entries {get;}
    internal IReadOnlyList<ProfileHistoryEvent> History {get;}
    internal ProfileLabelBook(IEnumerable<ProfileLabel>? entries=null,IEnumerable<ProfileHistoryEvent>? history=null)
    {
        var data=(entries??Array.Empty<ProfileLabel>()).Take(33).ToArray();var events=(history??Array.Empty<ProfileHistoryEvent>()).Take(33).ToArray();
        if(data.Length>32||data.Any(e=>e is null)||data.Select(e=>e.Id).Distinct(StringComparer.Ordinal).Count()!=data.Length||events.Length>32||events.Any(e=>e is null))
            throw new ProfileMetadataError("invalid profile metadata");
        Entries=Array.AsReadOnly(data);History=Array.AsReadOnly(events);
    }
    internal bool Same(ProfileLabelBook other)=>Entries.SequenceEqual(other.Entries)&&History.SequenceEqual(other.History);
    internal ProfileLabelBook WithEntries(IEnumerable<ProfileLabel> entries)=>new(entries,History);
    internal ProfileLabelBook WithHistory(IEnumerable<ProfileHistoryEvent> history)=>new(Entries,history);
    internal ProfileLabelBook Record(string? id,SavedRouteDraft? route,long time)=>WithHistory(History.Append(new ProfileHistoryEvent(Entries.FirstOrDefault(e=>e.Id==id&&route is not null&&e.Route==route)?.Id,time)).TakeLast(32));
    internal string? HistoryName(ProfileHistoryEvent entry)=>Entries.FirstOrDefault(e=>e.Id==entry.ProfileId)?.Name;
    internal IEnumerable<ProfileLabel> Favorites()=>Entries.Where(e=>e.Favorite);
    internal ProfileLabel[] Visible(string query,bool favoritesOnly)
    {
        string key;try{key=query.Normalize(NormalizationForm.FormC);}catch(ArgumentException){return Array.Empty<ProfileLabel>();}
        return Entries.Where(e=>(!favoritesOnly||e.Favorite)&&e.Name.Normalize(NormalizationForm.FormC).Contains(key,StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(e=>e.Favorite).ThenBy(e=>e.Name,StringComparer.CurrentCultureIgnoreCase).ThenBy(e=>e.Id).ToArray();
    }
}
internal sealed class ProfileMetadataStore(string path)
{
    // A name can require 12 JSON bytes per Unicode scalar. Bound the file
    // above the largest supported book (32 names/routes and 32 history receipts)
    // without reducing the independent count, name or address validation limits.
    private const int MaxBytes=64*1024;
    internal static ProfileMetadataStore Default()=>new(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"YRL","profile-metadata.json"));
    private string Parent=>Path.GetDirectoryName(path)??throw new ProfileMetadataError("metadata directory unavailable");
    private static FileAttributes? Attributes(string file){try{return File.GetAttributes(file);}catch(FileNotFoundException){return null;}catch(DirectoryNotFoundException){return null;}}
    private static void CheckEntry(FileAttributes attr,bool directory)
    {
        if((attr&(FileAttributes.ReparsePoint|FileAttributes.Device))!=0||((attr&FileAttributes.Directory)!=0)!=directory)throw new ProfileMetadataError("metadata entry unavailable");
    }
    private bool DirectoryAvailable(bool create)
    {
        var attr=Attributes(Parent);if(attr is null){if(!create)return false;Directory.CreateDirectory(Parent);attr=Attributes(Parent);}
        if(attr is null)throw new ProfileMetadataError("metadata directory unavailable");CheckEntry(attr.Value,true);return true;
    }
    private static bool Keys(JsonElement value,params string[] expected)
    {
        if(value.ValueKind!=JsonValueKind.Object)return false;var names=new HashSet<string>(StringComparer.Ordinal);
        foreach(var f in value.EnumerateObject())if(!names.Add(f.Name))return false;
        return names.SetEquals(expected);
    }
    private static ProfileLabelBook Decode(byte[] raw)
    {
        if(raw.Length>MaxBytes)throw new ProfileMetadataError("metadata too large");
        using var doc=JsonDocument.Parse(raw,new JsonDocumentOptions{MaxDepth=8});var root=doc.RootElement;
        if(root.ValueKind!=JsonValueKind.Object||!root.TryGetProperty("version",out var vnum)||vnum.ValueKind!=JsonValueKind.Number||!vnum.TryGetInt32(out int version)||version is not (1 or 2 or 3)||!Keys(root,version==3?new[]{"version","entries","history"}:new[]{"version","entries"})||root.GetProperty("entries").ValueKind!=JsonValueKind.Array)
            throw new ProfileMetadataError("invalid metadata");
        var entries=new List<ProfileLabel>();foreach(var item in root.GetProperty("entries").EnumerateArray()){
            var fields=version==1?new[]{"id","name","favorite"}:new[]{"id","name","favorite","route"};
            if(entries.Count>=32||!Keys(item,fields)||item.GetProperty("id").ValueKind!=JsonValueKind.String||item.GetProperty("name").ValueKind!=JsonValueKind.String||item.GetProperty("favorite").ValueKind is not (JsonValueKind.True or JsonValueKind.False))throw new ProfileMetadataError("invalid metadata");
            SavedRouteDraft? route=null;
            if(version>=2){var v=item.GetProperty("route");if(v.ValueKind!=JsonValueKind.Null){
                if(!Keys(v,"host","tcp","udp","spa")||v.GetProperty("host").ValueKind!=JsonValueKind.String)throw new ProfileMetadataError("invalid saved address");
                static ushort? ReadPort(JsonElement field,bool optional){if(optional&&field.ValueKind==JsonValueKind.Null)return null;if(field.ValueKind!=JsonValueKind.Number||!field.TryGetUInt16(out var port)||port==0)throw new ProfileMetadataError("invalid saved port");return port;}
                route=new(v.GetProperty("host").GetString()!,ReadPort(v.GetProperty("tcp"),false)!.Value,ReadPort(v.GetProperty("udp"),true),ReadPort(v.GetProperty("spa"),true));
            }}
            entries.Add(new(item.GetProperty("id").GetString()!,item.GetProperty("name").GetString()!,item.GetProperty("favorite").GetBoolean(),route));
        }
        var history=new List<ProfileHistoryEvent>();
        if(version==3){var a=root.GetProperty("history");if(a.ValueKind!=JsonValueKind.Array)throw new ProfileMetadataError("invalid history");
            foreach(var item in a.EnumerateArray()){
                if(history.Count>=32||!Keys(item,"profile_id","time")||item.GetProperty("profile_id").ValueKind is not (JsonValueKind.Null or JsonValueKind.String)||item.GetProperty("time").ValueKind!=JsonValueKind.Number||!item.GetProperty("time").TryGetInt64(out long time))throw new ProfileMetadataError("invalid history");
                history.Add(new(item.GetProperty("profile_id").GetString(),time));
            }
        }
        return new(entries,history);
    }
    private ProfileLabelBook Read()
    {
        var attr=Attributes(path);if(attr is null)return new();CheckEntry(attr.Value,false);
        using var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);if(stream.Length>MaxBytes)throw new ProfileMetadataError("metadata too large");
        using var data=new MemoryStream();var buf=new byte[MaxBytes+1];int n;
        while((n=stream.Read(buf,0,(int)Math.Min(buf.Length,MaxBytes+1-data.Length)))>0){data.Write(buf,0,n);if(data.Length>MaxBytes)throw new ProfileMetadataError("metadata too large");}
        return Decode(data.ToArray());
    }
    internal ProfileLabelBook Load()
    {
        try{return DirectoryAvailable(false)?Read():new();}
        catch(Exception e) when(e is IOException or UnauthorizedAccessException or JsonException or ArgumentException or NotSupportedException){throw new ProfileMetadataError("metadata unavailable");}
    }
    internal void Save(ProfileLabelBook book,ProfileLabelBook expected)
    {
        string? temporary=null;bool owned=false;
        try{
            DirectoryAvailable(true);string lockFile=Path.Combine(Parent,".profile-metadata.lock");var la=Attributes(lockFile);if(la is not null)CheckEntry(la.Value,false);
            using var guard=new FileStream(lockFile,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
            var before=Attributes(path);if(before is not null)CheckEntry(before.Value,false);
            if(!Read().Same(expected))throw new ProfileMetadataError("metadata changed before saving");
            var withRoutes=book.Entries.Select(e=>new{id=e.Id,name=e.Name,favorite=e.Favorite,route=e.Route is null?null:new{host=e.Route.Host,tcp=e.Route.Tcp,udp=e.Route.Udp,spa=e.Route.Spa}});
            var bytes=book.History.Count>0
                ?JsonSerializer.SerializeToUtf8Bytes(new{version=3,entries=withRoutes,history=book.History.Select(e=>new{profile_id=e.ProfileId,time=e.Time})})
                :book.Entries.Any(e=>e.Route is not null)?JsonSerializer.SerializeToUtf8Bytes(new{version=2,entries=withRoutes})
                :JsonSerializer.SerializeToUtf8Bytes(new{version=1,entries=book.Entries.Select(e=>new{id=e.Id,name=e.Name,favorite=e.Favorite})});if(bytes.Length>MaxBytes)throw new ProfileMetadataError("metadata too large");
            temporary=Path.Combine(Parent,".yrl-profile-"+Guid.NewGuid().ToString("N")+".tmp");
            using(var stage=new FileStream(temporary,FileMode.CreateNew,FileAccess.Write,FileShare.None)){owned=true;stage.Write(bytes);stage.Flush(true);}
            var now=Attributes(path);if(now is not null)CheckEntry(now.Value,false);
            if((before is null)!=(now is null)||!Read().Same(expected))throw new ProfileMetadataError("metadata changed before saving");
            File.Move(temporary,path,overwrite:before is not null);owned=false;
        }catch(Exception e) when(e is IOException or UnauthorizedAccessException or JsonException or ArgumentException or NotSupportedException){throw new ProfileMetadataError("metadata save not confirmed");}
        finally{if(owned&&temporary is not null)try{File.Delete(temporary);}catch(Exception e) when(e is IOException or UnauthorizedAccessException){throw new ProfileMetadataError("metadata cleanup not confirmed");}}
    }
}
