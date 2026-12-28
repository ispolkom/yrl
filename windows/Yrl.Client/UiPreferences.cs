using System;
using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Collections.Generic;

namespace Yrl.Client;

// Only the application presentation preference. Never save connection data.
internal sealed class UiPreferenceError(string message) : IOException(message);
internal sealed record UiPreferences
{
    internal string Language { get; }
    internal string Theme { get; }
    internal UiPreferences(string language = "system", string theme = "default")
    {
        if (language is not ("system" or "ru" or "en") || theme is not ("default" or "dark" or "light"))
            throw new UiPreferenceError("invalid UI preferences");
        Language=language;Theme=theme;
    }
    internal string ResolveTheme(string? environment)=>Theme!="default" ? Theme :
        string.Equals(environment,"light",StringComparison.OrdinalIgnoreCase)?"light":"dark";
    internal void ApplyLanguage()
    {
        if(Language=="system")return;
        var culture=CultureInfo.GetCultureInfo(Language=="en"?"en-US":"ru-RU");
        CultureInfo.CurrentUICulture=culture;CultureInfo.DefaultThreadCurrentUICulture=culture;
    }
}

internal sealed class UiPreferenceStore(string file)
{
    private const int MaxBytes=4096;
    internal static UiPreferenceStore Default()=>new(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"YRL","ui-preferences.json"));
    private string Parent=>Path.GetDirectoryName(file)??throw new UiPreferenceError("UI preferences directory unavailable");
    private static FileAttributes? Attributes(string path)
    {
        try{return File.GetAttributes(path);}catch(FileNotFoundException){return null;}catch(DirectoryNotFoundException){return null;}
    }
    private static void CheckEntry(FileAttributes attr,bool directory)
    {
        if((attr&(FileAttributes.ReparsePoint|FileAttributes.Device))!=0 || ((attr&FileAttributes.Directory)!=0)!=directory)
            throw new UiPreferenceError("UI preferences entry unavailable");
    }
    private bool CheckDirectory(bool create)
    {
        var attr=Attributes(Parent);
        if(attr is null){if(!create)return false;Directory.CreateDirectory(Parent);attr=Attributes(Parent);}
        if(attr is null)throw new UiPreferenceError("UI preferences directory unavailable");
        CheckEntry(attr.Value,true);return true;
    }
    private static UiPreferences Decode(byte[] raw)
    {
        if(raw.Length>MaxBytes)throw new UiPreferenceError("UI preferences too large");
        using var doc=JsonDocument.Parse(raw,new JsonDocumentOptions{MaxDepth=8});var root=doc.RootElement;
        if(root.ValueKind!=JsonValueKind.Object)throw new UiPreferenceError("invalid UI preferences");
        var keys=new HashSet<string>(StringComparer.Ordinal);foreach(var item in root.EnumerateObject())if(!keys.Add(item.Name))throw new UiPreferenceError("duplicate UI preferences");
        if(!keys.SetEquals(new[]{"version","language","theme"})||root.GetProperty("version").ValueKind!=JsonValueKind.Number||!root.GetProperty("version").TryGetInt32(out int v)||v!=1||root.GetProperty("language").ValueKind!=JsonValueKind.String||root.GetProperty("theme").ValueKind!=JsonValueKind.String)
            throw new UiPreferenceError("invalid UI preferences");
        return new(root.GetProperty("language").GetString()!,root.GetProperty("theme").GetString()!);
    }
    internal UiPreferences Load()
    {
        try{
            if(!CheckDirectory(false))return new();var attr=Attributes(file);if(attr is null)return new();CheckEntry(attr.Value,false);
            using var stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(stream.Length>MaxBytes)throw new UiPreferenceError("UI preferences too large");
            using var data=new MemoryStream();var buf=new byte[MaxBytes+1];int n;
            while((n=stream.Read(buf,0,(int)Math.Min(buf.Length,MaxBytes+1-data.Length)))>0){data.Write(buf,0,n);if(data.Length>MaxBytes)throw new UiPreferenceError("UI preferences too large");}
            return Decode(data.ToArray());
        }catch(Exception e) when(e is IOException or UnauthorizedAccessException or JsonException or ArgumentException or NotSupportedException){throw new UiPreferenceError("UI preferences unavailable");}
    }
    internal void Save(UiPreferences preferences)
    {
        string? temporary=null;bool owned=false;
        try{
            CheckDirectory(true);var before=Attributes(file);if(before is not null)CheckEntry(before.Value,false);
            var bytes=JsonSerializer.SerializeToUtf8Bytes(new{version=1,language=preferences.Language,theme=preferences.Theme});
            temporary=Path.Combine(Parent,".yrl-ui-"+Guid.NewGuid().ToString("N")+".tmp");
            using(var stage=new FileStream(temporary,FileMode.CreateNew,FileAccess.Write,FileShare.None)){owned=true;stage.Write(bytes);stage.Flush(true);}
            var now=Attributes(file);if(now is not null)CheckEntry(now.Value,false);
            if((before is null)!=(now is null))throw new UiPreferenceError("UI preferences changed before saving");
            File.Move(temporary,file,overwrite:before is not null);owned=false;
        }catch(Exception e) when(e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException){throw new UiPreferenceError("UI preferences save not confirmed");}
        finally{if(owned&&temporary is not null)try{File.Delete(temporary);}catch(Exception e) when(e is IOException or UnauthorizedAccessException){throw new UiPreferenceError("UI preferences cleanup not confirmed");}}
    }
}

// Startup choice is immutable for this process; pending saves apply on restart.
internal sealed class UiPreferenceSession
{
    private readonly UiPreferenceStore _store;
    internal UiPreferences Startup { get; }
    internal UiPreferences Saved { get; private set; }
    internal bool LoadFailed { get; private set; }
    internal UiPreferenceSession(UiPreferenceStore store)
    {
        _store=store;try{Saved=store.Load();}catch(UiPreferenceError){Saved=new();LoadFailed=true;}Startup=Saved;
    }
    internal void Save(UiPreferences value){_store.Save(value);Saved=value;LoadFailed=false;}
}
