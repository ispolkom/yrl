package org.yrl.android

import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/** Explicitly selected local documents may be copied only to an app-owned
 * workspace. No remote paths, writes through a content provider, or replacement. */
internal fun safeWorkspaceName(value:String?):String? {
    if(value.isNullOrEmpty()||value.startsWith(".")||value.endsWith(" ")||
        value==".."||value.any{it=='/'||it=='\\'||it.isISOControl()||it in '\u202a'..'\u202e'||it in '\u2066'..'\u2069'||it=='\u061c'||it=='\u200e'||it=='\u200f'})return null
    if(!Charsets.UTF_8.newEncoder().canEncode(value)||value.toByteArray(Charsets.UTF_8).size>255)return null
    return value
}
internal enum class WorkspaceFolderCreateStatus { CREATED, CONFLICT, INVALID, FAILED }
internal enum class WorkspaceCopyStatus { SAVED, SAVED_WARNING, CONFLICT, CANCELLED, NO_SPACE, INVALID, FAILED, CLEANUP_WARNING, PUBLISH_UNCERTAIN }
internal enum class WorkspaceCopyPhase { CAPACITY, STAGE, SOURCE, COPY, VERIFY, PUBLISH }
internal data class WorkspaceCopyResult(val status:WorkspaceCopyStatus,val bytes:Long=0,val sha256:String?=null,val phase:WorkspaceCopyPhase?=null)
internal data class WorkspaceItem(val name:String,val size:Long,val modified:Long)
internal enum class WorkspaceEdit { CHANGED, CONFLICT, REFUSED }
internal data class WorkspaceFolders(val names:List<String>,val more:Boolean)
private val confirmedReceiptStates = setOf(WorkspaceCopyStatus.SAVED, WorkspaceCopyStatus.SAVED_WARNING)
internal fun normalizeWorkspaceCopyResult(expectedSize:Long,result:WorkspaceCopyResult):WorkspaceCopyResult {
    if(result.status in confirmedReceiptStates) {
        if(result.bytes!=expectedSize||result.sha256?.matches(Regex("[0-9a-f]{64}"))!=true)
            return WorkspaceCopyResult(WorkspaceCopyStatus.PUBLISH_UNCERTAIN)
        return result
    }
    return result.copy(sha256=null)
}
internal fun workspaceStopsQueue(result:WorkspaceCopyResult):Boolean = result.status in setOf(
    WorkspaceCopyStatus.CANCELLED,WorkspaceCopyStatus.SAVED_WARNING,WorkspaceCopyStatus.CLEANUP_WARNING,WorkspaceCopyStatus.PUBLISH_UNCERTAIN)

/** Local queue presentation: only fully confirmed files count as saved. */
internal data class WorkspaceQueueTotals(val totalFiles:Int,val totalBytes:Long,val processed:Int=0,val savedFiles:Int=0,val savedBytes:Long=0,val skipped:Int=0,val warnings:Int=0,val uncertain:Int=0){
    init{require(totalFiles>0&&totalBytes in 0L..LOCAL_DIGEST_LIMIT&&processed>=0&&skipped>=0&&processed.toLong()+skipped<=totalFiles&&savedFiles>=0&&warnings>=0&&uncertain>=0&&savedFiles.toLong()+warnings+uncertain<=processed&&savedBytes in 0L..totalBytes)}
    val fraction:Int get(){
        if(savedFiles==totalFiles&&savedBytes==totalBytes)return 1000
        val byFiles=(savedFiles.toLong()*1000/totalFiles).toInt()
        return if(savedFiles==totalFiles&&totalBytes>0L)minOf(byFiles,(savedBytes*1000/totalBytes).toInt(),999) else byFiles.coerceAtMost(999)
    }
    fun finished(expectedSize:Long,result:WorkspaceCopyResult?):WorkspaceQueueTotals{
        require(processed+skipped<totalFiles&&expectedSize in 0L..totalBytes)
        if(result==null)return copy(skipped=skipped+1)
        val normalized=normalizeWorkspaceCopyResult(expectedSize,result)
        val saved=normalized.status==WorkspaceCopyStatus.SAVED
        val warning=normalized.status==WorkspaceCopyStatus.SAVED_WARNING
        val unknown=normalized.status in setOf(WorkspaceCopyStatus.CLEANUP_WARNING,WorkspaceCopyStatus.PUBLISH_UNCERTAIN)
        return copy(processed=processed+1,savedFiles=savedFiles+(if(saved)1 else 0),savedBytes=savedBytes+(if(saved)expectedSize else 0L),warnings=warnings+(if(warning)1 else 0),uncertain=uncertain+(if(unknown)1 else 0))
    }
}
internal fun workspaceStagingFraction(bytes:Long,size:Long):Int=if(size !in 1L..LOCAL_DIGEST_LIMIT)0 else (bytes.coerceIn(0L,size)*1000/size).toInt().coerceAtMost(999)
internal fun workspacePendingMarker(name:String):String =
    ".yrl-pending-"+MessageDigest.getInstance("SHA-256").digest(name.toByteArray(Charsets.UTF_8))
        .joinToString(""){"%02x".format(Locale.ROOT,it.toInt()and 0xff)}
internal class LocalWorkspace(private val root:Path,private val available:(Path)->Long={it.toFile().usableSpace},
                              private val link:(Path,Path)->Unit={dest,stage->Files.createLink(dest,stage)}){
    private fun directory(p:Path)=Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS)&&!Files.isSymbolicLink(p)
    private fun child(parent:Path,name:String?):Path?=safeWorkspaceName(name)?.let{parent.resolve(it)}
    /** Create a new local directory only. An existing name is never opened or replaced implicitly. */
    fun createFolder(name:String):WorkspaceFolderCreateStatus = workspaceLock.write {
        val dest=child(root,name)?:return@write WorkspaceFolderCreateStatus.INVALID
        try{
            try{Files.createDirectory(root)}catch(_:FileAlreadyExistsException){}
            if(!directory(root))return@write WorkspaceFolderCreateStatus.INVALID
            Files.createDirectory(dest)
            if(directory(dest))WorkspaceFolderCreateStatus.CREATED else WorkspaceFolderCreateStatus.FAILED
        }catch(_:FileAlreadyExistsException){WorkspaceFolderCreateStatus.CONFLICT}
         catch(_:Exception){WorkspaceFolderCreateStatus.FAILED}
    }
    /** The chooser is read-only and bounded; only known app-private folders. */
    fun existingFolder(name:String):Boolean{
        val d=child(root,name)?:return false
        return try{directory(root)&&directory(d)}catch(_:Exception){false}
    }
    fun folders():WorkspaceFolders?=try{
        if(Files.notExists(root,LinkOption.NOFOLLOW_LINKS)) WorkspaceFolders(emptyList(),false)
        else if(!directory(root))null
        else {
            val names=java.util.TreeSet<String>();var visited=0;var more=false
            Files.newDirectoryStream(root).use{paths->
                for(path in paths){
                    if(++visited>4096){more=true;break}
                    val name=safeWorkspaceName(path.fileName.toString())?:continue
                    if(!directory(path))continue
                    names.add(name)
                    if(names.size>64){names.pollLast();more=true}
                }
            }
            WorkspaceFolders(names.toList(),more)
        }
    }catch(_:Exception){null}
    fun entries(name:String):List<WorkspaceItem>?{
        val d=child(root,name)?:return null
        return try{
            if(!directory(root)||!directory(d))return null
            Files.newDirectoryStream(d).use { paths ->
                paths.filter { !it.fileName.toString().startsWith(".")&&Files.isRegularFile(it,LinkOption.NOFOLLOW_LINKS)&&
                    !Files.exists(d.resolve(workspacePendingMarker(it.fileName.toString())),LinkOption.NOFOLLOW_LINKS) }
                    .map{WorkspaceItem(it.fileName.toString(),Files.size(it),Files.getLastModifiedTime(it,LinkOption.NOFOLLOW_LINKS).toMillis())}.sortedBy{it.name}
            }
        }catch(_:Exception){null}
    }
    fun pendingCount(name:String):Int? {
        val d=child(root,name)?:return null
        return try{
            if(!directory(root)||!directory(d))return null
            Files.newDirectoryStream(d).use{paths->paths.count{it.fileName.toString().startsWith(".yrl-pending-")||it.fileName.toString().startsWith(".yrl-part-")}}
        }catch(_:Exception){null}
    }

    fun editFile(folder:String,item:WorkspaceItem,newFolder:String?=null,newName:String=item.name):WorkspaceEdit =
        workspaceLock.write {
            val parent=child(root,folder) ?: return@write WorkspaceEdit.REFUSED
            val source=child(parent,item.name) ?: return@write WorkspaceEdit.REFUSED
            try{
                if(!existingFolder(folder)||!Files.isRegularFile(source,LinkOption.NOFOLLOW_LINKS)||
                    Files.exists(parent.resolve(workspacePendingMarker(item.name)),LinkOption.NOFOLLOW_LINKS)||
                    Files.size(source)!=item.size||Files.getLastModifiedTime(source,LinkOption.NOFOLLOW_LINKS).toMillis()!=item.modified)
                    return@write WorkspaceEdit.REFUSED
                if(newFolder==null){
                    Files.delete(source)
                }else{
                    val targetFolder=child(root,newFolder) ?: return@write WorkspaceEdit.REFUSED
                    if(!existingFolder(newFolder))return@write WorkspaceEdit.REFUSED
                    val target=child(targetFolder,newName) ?: return@write WorkspaceEdit.REFUSED
                    if(source==target||Files.exists(targetFolder.resolve(workspacePendingMarker(newName)),LinkOption.NOFOLLOW_LINKS))
                        return@write WorkspaceEdit.CONFLICT
                    // Both folders are app-private. The provider's default move
                    // checks for an existing target; ATOMIC_MOVE alone may replace it.
                    Files.move(source,target)
                }
                WorkspaceEdit.CHANGED
            }catch(_:FileAlreadyExistsException){WorkspaceEdit.CONFLICT}
             catch(_:Exception){WorkspaceEdit.REFUSED}
        }

    fun editFolder(folder:String,newName:String?):WorkspaceEdit = workspaceLock.write {
        val source=child(root,folder) ?: return@write WorkspaceEdit.REFUSED
        try{
            if(!existingFolder(folder))return@write WorkspaceEdit.REFUSED
            if(newName==null){
                Files.delete(source) // only empty folders, including hidden staging files
            }else{
                val target=child(root,newName) ?: return@write WorkspaceEdit.REFUSED
                if(source==target)return@write WorkspaceEdit.CONFLICT
                Files.move(source,target)
            }
            WorkspaceEdit.CHANGED
        }catch(_:FileAlreadyExistsException){WorkspaceEdit.CONFLICT}
         catch(_:Exception){WorkspaceEdit.REFUSED}
    }

    private companion object { val workspaceLock=ReentrantReadWriteLock(true) }
    fun copyFile(folder:String,item:WorkspaceItem,to:String,allowed:()->Boolean,
                 progress:(Long)->Unit):WorkspaceCopyResult = workspaceLock.read {
        val source=child(root,folder)?.let{child(it,item.name)}
            ?: return@read WorkspaceCopyResult(WorkspaceCopyStatus.INVALID)
        if(!existingFolder(folder)||!Files.isRegularFile(source,LinkOption.NOFOLLOW_LINKS)||
            Files.exists(source.resolveSibling(workspacePendingMarker(item.name)),LinkOption.NOFOLLOW_LINKS)||
            Files.size(source)!=item.size||Files.getLastModifiedTime(source,LinkOption.NOFOLLOW_LINKS).toMillis()!=item.modified)
            return@read WorkspaceCopyResult(WorkspaceCopyStatus.INVALID)
        copyLocked(to,item.name,item.size,allowed,{Files.newInputStream(source,LinkOption.NOFOLLOW_LINKS)},progress)
    }

    fun copy(folder:String,name:String?,declaredSize:Long,allowed:()->Boolean,open:()->InputStream,
             progress:(Long)->Unit={}):WorkspaceCopyResult = workspaceLock.read {
        copyLocked(folder,name,declaredSize,allowed,open,progress)
    }

    private fun copyLocked(folder:String,name:String?,declaredSize:Long,allowed:()->Boolean,open:()->InputStream,
                           progress:(Long)->Unit):WorkspaceCopyResult{
        val dir=child(root,folder)?:return WorkspaceCopyResult(WorkspaceCopyStatus.INVALID)
        val dest=child(dir,name)?:return WorkspaceCopyResult(WorkspaceCopyStatus.INVALID)
        if(declaredSize !in 0L..LOCAL_DIGEST_LIMIT)return WorkspaceCopyResult(WorkspaceCopyStatus.INVALID)
        if(!allowed())return WorkspaceCopyResult(WorkspaceCopyStatus.CANCELLED)
        if(!directory(root)||!directory(dir))return WorkspaceCopyResult(WorkspaceCopyStatus.INVALID)
        if(Files.exists(dest,LinkOption.NOFOLLOW_LINKS)||Files.exists(dir.resolve(workspacePendingMarker(dest.fileName.toString())),LinkOption.NOFOLLOW_LINKS))
            return WorkspaceCopyResult(WorkspaceCopyStatus.CONFLICT)
        var stage:Path?=null
        var phase=WorkspaceCopyPhase.CAPACITY
        var result=WorkspaceCopyResult(WorkspaceCopyStatus.FAILED,phase=phase)
        try{
            if(available(dir)<declaredSize+64L*1024*1024)return WorkspaceCopyResult(WorkspaceCopyStatus.NO_SPACE)
            phase=WorkspaceCopyPhase.STAGE
            stage=Files.createTempFile(dir,".yrl-part-",".tmp")
            result=copyAndPublish(stage,dest,dir,declaredSize,allowed,open,progress){phase=it}
        }catch(_:FileAlreadyExistsException){result=WorkspaceCopyResult(WorkspaceCopyStatus.CONFLICT)}
         catch(error:Exception){
             val noSpace=error is java.nio.file.FileSystemException&&error.reason?.contains("No space left on device",ignoreCase=true)==true
             result=WorkspaceCopyResult(if(!allowed())WorkspaceCopyStatus.CANCELLED else if(noSpace)WorkspaceCopyStatus.NO_SPACE else WorkspaceCopyStatus.FAILED,phase=phase)
         }
        finally{
            try{stage?.let{Files.deleteIfExists(it)}}catch(_:Exception){
                result=if(result.status==WorkspaceCopyStatus.SAVED||result.status==WorkspaceCopyStatus.SAVED_WARNING)result.copy(status=WorkspaceCopyStatus.SAVED_WARNING)
                else if(result.status==WorkspaceCopyStatus.PUBLISH_UNCERTAIN)result
                else WorkspaceCopyResult(WorkspaceCopyStatus.CLEANUP_WARNING)
            }
        }
        return result
    }
    private fun copyAndPublish(stage:Path,dest:Path,dir:Path,size:Long,allowed:()->Boolean,
                               open:()->InputStream,progress:(Long)->Unit,phaseChanged:(WorkspaceCopyPhase)->Unit):WorkspaceCopyResult{
        var phase=WorkspaceCopyPhase.SOURCE
        fun enter(next:WorkspaceCopyPhase){phase=next;phaseChanged(next)}
        fun cancelled()=WorkspaceCopyResult(WorkspaceCopyStatus.CANCELLED)
        fun failed()=WorkspaceCopyResult(WorkspaceCopyStatus.FAILED,phase=phase)
        if(!allowed())return cancelled()
        val md=MessageDigest.getInstance("SHA-256");var bytes=0L
        enter(WorkspaceCopyPhase.SOURCE)
        open().use { input ->
            enter(WorkspaceCopyPhase.COPY)
            FileChannel.open(stage,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS).use { out ->
                val buffer=ByteArray(64*1024)
                while(true){
                    if(!allowed())return cancelled()
                    val n=input.read(buffer,0,minOf(buffer.size.toLong(),size-bytes+1).toInt())
                    if(n<0)break
                    if(n==0||n>size-bytes)return failed()
                    if(!allowed())return cancelled()
                    val data=ByteBuffer.wrap(buffer,0,n)
                    while(data.hasRemaining()) {if(!allowed())return cancelled();if(out.write(data)<=0)return failed()}
                    md.update(buffer,0,n);bytes+=n;progress(bytes)
                }
                if(bytes!=size||!allowed())return if(!allowed())cancelled()else failed()
                out.force(true)
            }
        }
        val digest=md.digest().joinToString(""){"%02x".format(Locale.ROOT,it.toInt()and 0xff)}
        enter(WorkspaceCopyPhase.VERIFY)
        val readback=digestLocalDocument(size,allowed){Files.newInputStream(stage,LinkOption.NOFOLLOW_LINKS)}
        if(!allowed())return cancelled()
        if(readback?.sha256!=digest||readback.bytes!=bytes)return failed()
        // Prefer atomic no-replacement publication. Android can explicitly
        // reject hard links in app-private storage; no replace-capable move.
        enter(WorkspaceCopyPhase.PUBLISH)
        try{link(dest,stage)}catch(_:java.nio.file.AccessDeniedException){
            return publishExclusive(stage,dest,dir,bytes,digest,allowed)
        }catch(_:UnsupportedOperationException){
            return publishExclusive(stage,dest,dir,bytes,digest,allowed)
        }
        // Cancellation after the successful link does not undo a completed file.
        return WorkspaceCopyResult(if(syncDir(dir))WorkspaceCopyStatus.SAVED else WorkspaceCopyStatus.SAVED_WARNING,bytes,digest)
    }
    private fun syncDir(dir:Path)=try{FileChannel.open(dir,StandardOpenOption.READ).use{it.force(true)};true}catch(_:Exception){false}
    private fun identity(path:Path):Any?=try{
        Files.readAttributes(path,java.nio.file.attribute.BasicFileAttributes::class.java,LinkOption.NOFOLLOW_LINKS).fileKey()
    }catch(_:Exception){null}

    /** No replacement even on a filesystem which prohibits hardlinks.
     * A pending marker hides incomplete bytes from our private catalog.
     * Interrupted marker/file pairs are not automatically deleted or retried. */
    private fun publishExclusive(stage:Path,dest:Path,dir:Path,size:Long,digest:String,allowed:()->Boolean):WorkspaceCopyResult{
        if(!allowed())return WorkspaceCopyResult(WorkspaceCopyStatus.CANCELLED)
        if(available(dir)<size+64L*1024*1024)return WorkspaceCopyResult(WorkspaceCopyStatus.NO_SPACE)
        val marker=dir.resolve(workspacePendingMarker(dest.fileName.toString()))
        var markerOwned=false;var destOwned=false;var completed=false;var key:Any?=null
        var result=WorkspaceCopyResult(WorkspaceCopyStatus.FAILED,phase=WorkspaceCopyPhase.PUBLISH)
        try{
            Files.createFile(marker);markerOwned=true
            val markerSynced=syncDir(dir)
            if(!allowed())result=WorkspaceCopyResult(WorkspaceCopyStatus.CANCELLED)
            else {
                FileChannel.open(dest,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS).use{out->
                    destOwned=true;key=identity(dest)
                    Files.newInputStream(stage,LinkOption.NOFOLLOW_LINKS).use{input->
                        val buffer=ByteArray(64*1024);var bytes=0L
                        while(true){
                            if(!allowed())break
                            val n=input.read(buffer,0,minOf(buffer.size.toLong(),size-bytes+1).toInt())
                            if(n<0)break
                            check(n>0&&n<=size-bytes)
                            val data=ByteBuffer.wrap(buffer,0,n)
                            while(data.hasRemaining()){if(!allowed())break;check(out.write(data)>0)}
                            if(!allowed())break
                            bytes+=n
                        }
                        if(allowed()){check(bytes==size);out.force(true)}
                    }
                }
                if(!allowed())result=WorkspaceCopyResult(WorkspaceCopyStatus.CANCELLED)
                else {
                    val readback=digestLocalDocument(size,allowed){Files.newInputStream(dest,LinkOption.NOFOLLOW_LINKS)}
                    if(!allowed())result=WorkspaceCopyResult(WorkspaceCopyStatus.CANCELLED)
                    else if(readback?.sha256==digest&&readback.bytes==size){
                        completed=true
                        result=WorkspaceCopyResult(if(markerSynced)WorkspaceCopyStatus.SAVED else WorkspaceCopyStatus.SAVED_WARNING,size,digest)
                    }
                }
            }
        }catch(_:FileAlreadyExistsException){result=WorkspaceCopyResult(WorkspaceCopyStatus.CONFLICT)}
         catch(_:Exception){result=WorkspaceCopyResult(if(allowed())WorkspaceCopyStatus.FAILED else WorkspaceCopyStatus.CANCELLED,phase=WorkspaceCopyPhase.PUBLISH)}
        finally{
            // Only delete the exclusive file we created, with verified identity.
            // If identity/cleanup cannot be proven, retain marker and report uncertainty.
            var removable=markerOwned
            if(destOwned&&!completed){
                try{
                    if(key==null||key!=identity(dest))removable=false
                    else Files.delete(dest)
                }catch(_:Exception){removable=false}
            }
            if(markerOwned&&removable){
                try{Files.delete(marker)}catch(_:Exception){removable=false}
            }
            if(markerOwned&&!removable)result=WorkspaceCopyResult(WorkspaceCopyStatus.PUBLISH_UNCERTAIN)
            else if(completed&&!syncDir(dir))result=result.copy(status=WorkspaceCopyStatus.SAVED_WARNING)
        }
        return result
    }
}
