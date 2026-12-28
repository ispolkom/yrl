using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Security.Cryptography;
using Yrl.Client;

static void Check(bool ok, string reason) { if (!ok) throw new Exception(reason); }
string root = Path.Combine(Path.GetTempPath(), "yrl-local-copy-fixture-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
try
{
    string source = Directory.CreateDirectory(Path.Combine(root, "Источник")).FullName;
    string destination = Directory.CreateDirectory(Path.Combine(root, "Назначение")).FullName;
    string[] paths = Enumerable.Range(0, 32).Select(i => Path.Combine(source, $"{i:00}-Файл 😀 𐐀.txt")).ToArray();
    for (int i = 0; i < paths.Length; ++i) File.WriteAllBytes(paths[i], Enumerable.Repeat((byte)i, i*128).ToArray());
    string[] hashes = paths.Select(p => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p))).ToLowerInvariant()).ToArray();
    string conflict = Path.Combine(destination,Path.GetFileName(paths[3])); File.WriteAllText(conflict,"preserve");
    var items = LocalCopyQueue.Plan(paths,destination); Check(items.Length==32,"selection");
    var result = LocalCopyQueue.Run(items,CancellationToken.None,_=>{});
    Check(result.Count(r=>r.State==LocalCopyState.Saved)==31 && result[3].State==LocalCopyState.Exists,"outcomes");
    Check(File.ReadAllText(conflict)=="preserve","conflict changed");
    for (int i=0;i<paths.Length;i++) { Check(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(paths[i]))).ToLowerInvariant()==hashes[i],"source changed"); if(i!=3) Check(result[i].Sha256==hashes[i] && File.ReadAllBytes(items[i].Destination).SequenceEqual(File.ReadAllBytes(paths[i])),"bad saved digest"); }
    Check(!Directory.EnumerateFiles(destination,".yrl-local-*").Any(),"stage residue"); Console.WriteLine("32_FILES_PRESERVE_EMPTY_UNICODE_OK");
    string cancelled = Directory.CreateDirectory(Path.Combine(root,"cancelled")).FullName;
    using (var stop=new CancellationTokenSource())
    {
        var second=LocalCopyQueue.Plan(paths,cancelled);
        result=LocalCopyQueue.Run(second,stop.Token,rows=>{if(rows[1].State==LocalCopyState.Verifying)stop.Cancel();});
        Check(result[0].State==LocalCopyState.Saved && result[1].State==LocalCopyState.Cancelled && result.Skip(2).All(r=>r.State==LocalCopyState.Skipped),"cancel outcomes");
        Check(Directory.EnumerateFiles(cancelled).Count()==1,"cancel stage/extra files");
    }
    Console.WriteLine("CANCEL_PRESERVES_FIRST_OK");
    string race=Directory.CreateDirectory(Path.Combine(root,"conflict-during-copy")).FullName;
    var row=LocalCopyQueue.Plan(new[]{paths[1]},race);bool created=false;
    result=LocalCopyQueue.Run(row,CancellationToken.None,rows=>{if(!created && rows[0].State==LocalCopyState.Verifying){created=true;File.WriteAllText(row[0].Destination,"late existing");}});
    Check(result[0].State==LocalCopyState.Exists && File.ReadAllText(row[0].Destination)=="late existing" && !Directory.EnumerateFiles(race,".yrl-local-*").Any(),"late conflict replaced or residue"); Console.WriteLine("LATE_CONFLICT_NO_REPLACE_OK");
    bool refused=false;try{LocalCopyQueue.Plan(paths.Concat(new[]{paths[0]}).ToArray(),race);}catch(IOException){refused=true;}Check(refused,"selection limit not enforced");
    refused=false;try{LocalCopyQueue.Plan(new[]{paths[0],paths[0]},race);}catch(IOException){refused=true;}Check(refused,"duplicate target not rejected"); Console.WriteLine("BOUNDS_AND_DUPLICATES_OK");
    string longDir=root;for(int i=0;i<7;i++)longDir=Directory.CreateDirectory(Path.Combine(longDir,"long-directory-name-"+new string('x',30))).FullName;
    string longSrc=Path.Combine(longDir,"длинное имя.txt");File.WriteAllText(longSrc,"fixture");string longDest=Directory.CreateDirectory(Path.Combine(longDir,"dest")).FullName;
    result=LocalCopyQueue.Run(LocalCopyQueue.Plan(new[]{longSrc},longDest),CancellationToken.None,_=>{});Check(result[0].State==LocalCopyState.Saved && File.ReadAllText(result[0].Item.Destination)=="fixture","long path");Console.WriteLine("LONG_LOCAL_PATH_OK");
    var meta = LocalCopyQueue.DescribeMetadata(paths[10]);
    Check(meta.Size==1280 && meta.ModifiedUtc.HasValue && !meta.Directory,"local metadata exact");
    var folderMeta=LocalCopyQueue.DescribeMetadata(source);
    Check(folderMeta.Directory && folderMeta.Size is null && folderMeta.ModifiedUtc.HasValue,"directory metadata");
    var absent=LocalCopyQueue.DescribeMetadata(Path.Combine(source,"absent"));
    Check(absent.Size is null && absent.ModifiedUtc is null,"unavailable metadata");
    // Use fixed synthetic metadata to prove numeric sort and stable identities.
    var sorted=LocalCatalogMetadata.Order(new[]{meta,folderMeta,absent,LocalCopyQueue.DescribeMetadata(paths[1])},"size",true);
    Check(sorted[0].RawPath==source && sorted[1].RawPath==paths[10] && sorted[2].RawPath==paths[1] && sorted[3].RawPath==absent.RawPath,"directory-first numeric order, unknown last");
    Check(LocalCatalogMetadata.SizeLabel(1536,false)=="1,5 КиБ" && LocalCatalogMetadata.SizeLabel(1024,true)=="1.0 KiB","IEC labels");
    Console.WriteLine("LOCAL_METADATA_ORDER_FORMAT_OK");
    var simulated=items.Select((item,i)=>new LocalCopyRow(item,i==0?LocalCopyState.Saved:i==1?LocalCopyState.Cancelled:LocalCopyState.Skipped)).ToArray();
    var summary=LocalCopyQueue.Summarize(simulated,true);
    Check(summary.Saved==1&&summary.Processed==2&&summary.Skipped==30&&summary.Cancelled==1&&summary.SavedFraction==1.0/32&&summary.Status=="partial_cancelled","cancelled queue summary");
    var emptyFailed=new[]{new LocalCopyRow(items[1],LocalCopyState.Saved),new LocalCopyRow(items[0],LocalCopyState.Failed)};
    var partial=LocalCopyQueue.Summarize(emptyFailed,true);
    Check(partial.SavedBytes==partial.TotalBytes&&partial.SavedFraction==.5&&partial.Status=="partial_error","failed empty file not full success");
    Check(LocalCopyQueue.Summarize(new[]{new LocalCopyRow(items[0],LocalCopyState.Uncertain)},true).Status=="uncertain","uncertain summary");
    var unfinished=new[]{new LocalCopyRow(items[0],LocalCopyState.Saved),new LocalCopyRow(items[1],LocalCopyState.Uncertain),new LocalCopyRow(items[2],LocalCopyState.Copying),new LocalCopyRow(items[3],LocalCopyState.Verifying),new LocalCopyRow(items[4],LocalCopyState.Queued)};
    var finalSnapshot=LocalCopyQueue.Summarize(unfinished,true);
    Check(finalSnapshot.Saved==1&&finalSnapshot.Processed==2&&finalSnapshot.Uncertain==1&&finalSnapshot.Unresolved==3&&finalSnapshot.Skipped==0&&finalSnapshot.SavedFraction==.2&&finalSnapshot.Status=="uncertain","final unresolved snapshot");
    var terminalUnknown=LocalCopyQueue.Summarize(new[]{new LocalCopyRow(items[0],LocalCopyState.Uncertain),new LocalCopyRow(items[1],LocalCopyState.Skipped)},true);
    Check(terminalUnknown.Unresolved==0&&terminalUnknown.RequiresNoRetryNotice,"terminal uncertain needs no-retry notice");
    Check(finalSnapshot.RequiresNoRetryNotice&&!summary.RequiresNoRetryNotice&&!partial.RequiresNoRetryNotice,"no-retry warning only for uncertain or unresolved final results");
    Console.WriteLine("HONEST_OUTCOME_SUMMARY_OK");
    Check(LocalCopyQueue.IsNoSpaceHResult(unchecked((int)0x80070070))&&LocalCopyQueue.IsNoSpaceHResult(unchecked((int)0x80070027))&&!LocalCopyQueue.IsNoSpaceHResult(unchecked((int)0x80070005)),"disk full classification");
    string space=Directory.CreateDirectory(Path.Combine(root,"synthetic-space")).FullName;bool injected=false;
    result=LocalCopyQueue.Run(LocalCopyQueue.Plan(new[]{paths[2],paths[1]},space),CancellationToken.None,rows=>{if(!injected&&rows[0].State==LocalCopyState.Copying&&rows[0].Done>0){injected=true;throw new IOException("synthetic disk full",unchecked((int)0x80070070));}});
    Check(injected&&result[0].State==LocalCopyState.NoSpace&&result[1].State==LocalCopyState.Saved,"no space and next smaller file");
    Check(!File.Exists(result[0].Item.Destination)&&File.ReadAllBytes(result[1].Item.Destination).SequenceEqual(File.ReadAllBytes(paths[1]))&&!Directory.EnumerateFiles(space,".yrl-local-*").Any(),"no space cleanup");
    Console.WriteLine("SYNTHETIC_DISK_FULL_NEXT_FILE_OK");
    string staleSource=Path.Combine(source,"snapshot.txt"); File.WriteAllText(staleSource,"old");
    string staleDest=Directory.CreateDirectory(Path.Combine(root,"stale")).FullName;
    var snapshot=LocalCopyQueue.DescribeMetadata(staleSource,true);
    Check(snapshot.Stamp is not null,"selection stamp missing");
    if(OperatingSystem.IsWindows()) Check(snapshot.Stamp!.Native,"Windows native file identity missing");
    File.WriteAllText(staleSource,"new and longer");
    refused=false;try{LocalCopyQueue.Plan(new[]{snapshot},staleDest);}catch(IOException){refused=true;}
    Check(refused&&!Directory.EnumerateFileSystemEntries(staleDest).Any(),"stale preview accepted");
    // New explicit selection is valid; queue rejects change after confirmation.
    var confirmed=LocalCopyQueue.Plan(new[]{LocalCopyQueue.DescribeMetadata(staleSource,true)},staleDest);
    File.WriteAllText(staleSource,"another, clearly different length");
    result=LocalCopyQueue.Run(confirmed,CancellationToken.None,_=>{});
    Check(result[0].State==LocalCopyState.Failed&&!Directory.EnumerateFileSystemEntries(staleDest).Any(),"changed confirmed file saved");
    Console.WriteLine("STALE_PREVIEW_AND_CONFIRMED_SIZE_REFUSED_OK");
    if(OperatingSystem.IsWindows())
    {
        File.WriteAllText(staleSource,"old"); var selected=LocalCopyQueue.DescribeMetadata(staleSource,true);
        var same=LocalCopyQueue.Plan(new[]{selected},staleDest);
        string newInode=Path.Combine(source,"new-inode.txt"); File.WriteAllText(newInode,"new");
        File.SetLastWriteTimeUtc(newInode,selected.ModifiedUtc!.Value);
        File.SetCreationTimeUtc(newInode,selected.Stamp!.Created);
        File.Move(newInode,staleSource,true);
        var current=LocalCopyQueue.DescribeMetadata(staleSource,true);
        Check(current.Size==selected.Size&&current.ModifiedUtc==selected.ModifiedUtc,"same-size exact timestamp fixture");
        Check((current.Stamp!.Volume,current.Stamp.IdLow,current.Stamp.IdHigh)!=(selected.Stamp.Volume,selected.Stamp.IdLow,selected.Stamp.IdHigh),"distinct native file ID missing");
        refused=false;try{LocalCopyQueue.Plan(new[]{selected},staleDest);}catch(IOException){refused=true;}
        Check(refused,"same-size replacement accepted at planning");
        result=LocalCopyQueue.Run(same,CancellationToken.None,_=>{});
        Check(result[0].State==LocalCopyState.Failed&&!Directory.EnumerateFileSystemEntries(staleDest).Any()&&File.ReadAllText(staleSource)=="new","same-size replaced inode copied");
        var fresh=LocalCopyQueue.Plan(new[]{LocalCopyQueue.DescribeMetadata(staleSource,true)},staleDest);
        result=LocalCopyQueue.Run(fresh,CancellationToken.None,_=>{});
        Check(result[0].State==LocalCopyState.Saved&&File.ReadAllText(result[0].Item.Destination)=="new","fresh selection not accepted");
        Console.WriteLine("WINDOWS_NATIVE_FILE_ID_REPLACEMENT_REFUSED_AND_FRESH_SELECTION_OK");
        Console.WriteLine("WINDOWS_NATIVE_FILE_ID_PASS=1");
    }
    else Console.WriteLine("WINDOWS_NATIVE_FILE_ID_REPLACEMENT_SKIPPED=non-Windows model");
    var eligibilityMeta=new LocalCatalogMetadata("synthetic",false,1,DateTime.UnixEpoch,new LocalFileStamp(1,DateTime.UnixEpoch,DateTime.UnixEpoch,0,0,0,0,false));
    Check(LocalCopyQueue.IsEligibleSource(eligibilityMeta)&&!LocalCopyQueue.IsEligibleSource(eligibilityMeta with{Directory=true})&&!LocalCopyQueue.IsEligibleSource(eligibilityMeta with{Stamp=null})&&!LocalCopyQueue.IsEligibleSource(eligibilityMeta with{Size=2}),"metadata-only eligibility");
    var large=eligibilityMeta with{Size=LocalCopyQueue.MaxFile,Stamp=eligibilityMeta.Stamp! with{Size=LocalCopyQueue.MaxFile}};
    Check(LocalCopyQueue.SelectionFits(new[]{eligibilityMeta})&&LocalCopyQueue.SelectionFits(Enumerable.Repeat(large,4).ToArray())&&!LocalCopyQueue.SelectionFits(Enumerable.Repeat(large,5).ToArray()),"total bound without file IO");
    Check(!LocalCopyQueue.SelectionFits(Enumerable.Repeat(eligibilityMeta,33).ToArray())&&!LocalCopyQueue.IsEligibleSource(large with{Size=LocalCopyQueue.MaxFile+1,Stamp=large.Stamp! with{Size=LocalCopyQueue.MaxFile+1}}),"count and per-file bound");
    var tooLarge=large with{Size=LocalCopyQueue.MaxFile+1,Stamp=large.Stamp! with{Size=LocalCopyQueue.MaxFile+1}};
    var cases=new[]{
        (Array.Empty<LocalCatalogMetadata>(),LocalSelectionBlock.Empty),
        (Enumerable.Repeat(eligibilityMeta,32).ToArray(),LocalSelectionBlock.None),
        (Enumerable.Repeat(eligibilityMeta,33).ToArray(),LocalSelectionBlock.CountLimit),
        (new[]{eligibilityMeta with{Directory=true}},LocalSelectionBlock.Ineligible),
        (new[]{eligibilityMeta with{Stamp=null}},LocalSelectionBlock.Ineligible),
        (new[]{tooLarge},LocalSelectionBlock.Ineligible),
        (new[]{large},LocalSelectionBlock.None),
        (Enumerable.Repeat(large,4).ToArray(),LocalSelectionBlock.None),
        (Enumerable.Repeat(large,4).Append(eligibilityMeta).ToArray(),LocalSelectionBlock.TotalLimit),
        (Enumerable.Repeat(tooLarge,33).ToArray(),LocalSelectionBlock.CountLimit)
    };
    foreach(var (selection,reason) in cases){
        Check(LocalCopyQueue.SelectionBlock(selection)==reason,"selection explanatory classification: "+reason);
        Check(LocalCopyQueue.SelectionFits(selection)==(reason==LocalSelectionBlock.None),"selection guard/reason consistency");
    }
    Console.WriteLine("LOCAL_SELECTION_BLOCK_REASONS_OK=1");
    string child=Directory.CreateDirectory(Path.Combine(destination,"Архив 😀")).FullName;
    string nested=Directory.CreateDirectory(Path.Combine(child,"nested")).FullName;
    string sibling=Directory.CreateDirectory(destination+"-sibling").FullName;
    Check(LocalCopyQueue.DestinationChild(destination,destination,child)==child,"direct local child opened");
    Check(LocalCopyQueue.DestinationChild(destination,child,nested)==nested,"nested local child opened");
    Check(LocalCopyQueue.DestinationChild(destination,destination,nested) is null,"non-direct child refused");
    Check(LocalCopyQueue.DestinationChild(destination,destination,conflict) is null,"regular file not a folder");
    Check(LocalCopyQueue.DestinationChild(destination,destination,sibling) is null,"sibling prefix not inside root");
    Check(LocalCopyQueue.DestinationParent(destination,nested)==child&&LocalCopyQueue.DestinationParent(destination,child)==destination,"parent path inside explicit root");
    Check(LocalCopyQueue.DestinationParent(destination,destination) is null&&LocalCopyQueue.DestinationParent(destination,sibling) is null,"root boundary and outside parent refused");
    if(!OperatingSystem.IsWindows())
    {
        string shortcut=Path.Combine(destination,"shortcut");
        Directory.CreateSymbolicLink(shortcut,sibling);
        Check(LocalCopyQueue.DestinationChild(destination,destination,shortcut) is null,"symbolic child not a local directory");
        Directory.Delete(shortcut);
    }
    Check(File.ReadAllText(conflict)=="preserve","navigation does not mutate prior file");
    Console.WriteLine("LOCAL_DESTINATION_NAVIGATION_BOUNDARY_OK");
    string browser=Directory.CreateDirectory(Path.Combine(root,"SourceBrowser")).FullName;
    string folderRow=Directory.CreateDirectory(Path.Combine(browser,"Папка")).FullName;
    string fileRow=Path.Combine(browser,"Яна 😀.txt");File.WriteAllText(fileRow,"synthetic");
    var listed=LocalCopyQueue.DescribeSourceFolder(browser);
    Check(listed.Folder==browser&&listed.Entries.Length==2&&!listed.Truncated,"bounded read-only source listing");
    var browsedFile=listed.Entries.Single(x=>x.RawPath==fileRow);
    var browsedDirectory=listed.Entries.Single(x=>x.RawPath==folderRow);
    Check(LocalCopyQueue.IsEligibleSource(browsedFile)&&browsedFile.Size==9&&!LocalCopyQueue.IsEligibleSource(browsedDirectory),"file metadata eligible, directory not copyable");
    Check(File.ReadAllText(fileRow)=="synthetic","listing did not mutate source");
    string crowded=Directory.CreateDirectory(Path.Combine(root,"SourceBrowserLimit")).FullName;
    for(int i=0;i<257;i++)File.WriteAllBytes(Path.Combine(crowded,$"item-{i:000}"),Array.Empty<byte>());
    var bounded=LocalCopyQueue.DescribeSourceFolder(crowded);
    Check(bounded.Entries.Length==256&&bounded.Truncated,"source listing bound explicit");
    Console.WriteLine("LOCAL_SOURCE_FOLDER_LISTING_OK");
    Console.WriteLine("LOCAL_COPY_QUEUE_PASS=14");
}
finally { Directory.Delete(root,true); }
