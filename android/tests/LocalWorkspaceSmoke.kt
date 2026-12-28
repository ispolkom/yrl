package org.yrl.android

import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.MessageDigest
fun main(){
 var n=0
 fun c(ok:Boolean,name:String){check(ok){name};n++}
 val tmp=Files.createTempDirectory("yrl-test-local-workspace-")
 try{
  var queue=WorkspaceQueueTotals(3,10)
  c(queue.fraction==0&&queue.processed==0,"empty queue progress")
  queue=queue.finished(10,WorkspaceCopyResult(WorkspaceCopyStatus.SAVED,10,"a".repeat(64)))
  c(queue.savedFiles==1&&queue.savedBytes==10L&&queue.fraction==333,"one of three files saved; incomplete zero-byte operations must not look complete")
  queue=queue.finished(0,WorkspaceCopyResult(WorkspaceCopyStatus.CANCELLED))
  c(queue.processed==2&&queue.savedFiles==1&&queue.fraction==333,"cancelled operation does not count as saved")
  queue=queue.finished(0,null)
  c(queue.processed==2&&queue.skipped==1&&queue.savedFiles==1&&queue.fraction==333,"skipped operation not processed or saved")
  var emptyQueue=WorkspaceQueueTotals(2,0)
  emptyQueue=emptyQueue.finished(0,WorkspaceCopyResult(WorkspaceCopyStatus.SAVED_WARNING,0,"a".repeat(64)))
  c(emptyQueue.fraction==0&&emptyQueue.savedFiles==0&&emptyQueue.warnings==1,"saved-with-warning is not fully confirmed")
  emptyQueue=emptyQueue.finished(0,WorkspaceCopyResult(WorkspaceCopyStatus.SAVED,0,"a".repeat(64)))
  c(emptyQueue.fraction==500,"warning must not show all zero-byte files confirmed")
  val allEmpty=WorkspaceQueueTotals(2,0).finished(0,WorkspaceCopyResult(WorkspaceCopyStatus.SAVED,0,"a".repeat(64))).finished(0,WorkspaceCopyResult(WorkspaceCopyStatus.SAVED,0,"a".repeat(64)))
  c(allEmpty.fraction==1000&&allEmpty.savedFiles==2,"all zero-byte files confirmed")
  val invalidReceipt=normalizeWorkspaceCopyResult(10,WorkspaceCopyResult(WorkspaceCopyStatus.SAVED,9,"a".repeat(64)))
  c(invalidReceipt.status==WorkspaceCopyStatus.PUBLISH_UNCERTAIN&&invalidReceipt.sha256==null,"invalid saved receipt becomes uncertain without digest")
  c(workspaceStopsQueue(invalidReceipt)&&workspaceStopsQueue(WorkspaceCopyResult(WorkspaceCopyStatus.SAVED_WARNING))&&workspaceStopsQueue(WorkspaceCopyResult(WorkspaceCopyStatus.CLEANUP_WARNING))&&workspaceStopsQueue(WorkspaceCopyResult(WorkspaceCopyStatus.CANCELLED)),"uncertain warning or cancelled stops remaining queue")
  c(!workspaceStopsQueue(WorkspaceCopyResult(WorkspaceCopyStatus.CONFLICT))&&!workspaceStopsQueue(WorkspaceCopyResult(WorkspaceCopyStatus.NO_SPACE)),"definite conflict or no-space can continue")
  var queueStopped=false;var attempted=0;var simulated=WorkspaceQueueTotals(3,30)
  for(raw in listOf(WorkspaceCopyResult(WorkspaceCopyStatus.SAVED,10,"a".repeat(64)),WorkspaceCopyResult(WorkspaceCopyStatus.SAVED,1,"b".repeat(64)),WorkspaceCopyResult(WorkspaceCopyStatus.SAVED,10,"c".repeat(64)))){
   if(queueStopped){simulated=simulated.finished(10,null);continue}
   attempted++;val checked=normalizeWorkspaceCopyResult(10,raw);simulated=simulated.finished(10,checked);queueStopped=workspaceStopsQueue(checked)
  }
  c(attempted==2&&simulated.processed==2&&simulated.skipped==1&&simulated.savedFiles==1&&simulated.savedBytes==10L&&simulated.uncertain==1&&simulated.fraction==333,"prior confirmed file stays saved and remaining operation is not started")
  val uncertain=WorkspaceQueueTotals(1,1).finished(1,WorkspaceCopyResult(WorkspaceCopyStatus.PUBLISH_UNCERTAIN,1))
  c(uncertain.fraction==0&&uncertain.savedBytes==0L&&uncertain.processed==1,"uncertain publication not counted")
  val mismatched=WorkspaceQueueTotals(1,10).finished(1,WorkspaceCopyResult(WorkspaceCopyStatus.SAVED,1,"a".repeat(64)))
  c(mismatched.fraction==100,"inconsistent planned bytes cannot report full completion")
  val missingDigest=WorkspaceQueueTotals(1,1).finished(1,WorkspaceCopyResult(WorkspaceCopyStatus.SAVED,1,"bad"))
  c(missingDigest.savedFiles==0&&missingDigest.fraction==0,"invalid digest not counted as verified")
  c(workspaceStagingFraction(10,10)==999&&workspaceStagingFraction(0,0)==0&&workspaceStagingFraction(5,10)==500,"staging never claims completion")
  val root=tmp.resolve("workspace");val w=LocalWorkspace(root)
  c(w.folders()?.names==emptyList<String>()&&!Files.exists(root),"listing missing workspace never creates it")
  c(!w.existingFolder("missing")&&!Files.exists(root),"opening missing catalog entry does not create it")
  c(w.createFolder("../outside")==WorkspaceFolderCreateStatus.INVALID,"traversal rejected")
  c(w.createFolder(".hidden")==WorkspaceFolderCreateStatus.INVALID,"internal stage prefix rejected")
  c(safeWorkspaceName("Яна 😀.txt")!=null&&safeWorkspaceName("a/b")==null&&safeWorkspaceName("a\\b")==null,"unicode and path controls")
  c(safeWorkspaceName("a".repeat(256))==null&&safeWorkspaceName("bad\u202e.txt")==null,"name bound and bidi")
  c(w.createFolder("Тестовая папка")==WorkspaceFolderCreateStatus.CREATED&&w.existingFolder("Тестовая папка"),"explicit folder create then read-only open")
  val data="artificial sample".toByteArray();val sha=MessageDigest.getInstance("SHA-256").digest(data).joinToString(""){"%02x".format(it)}
  c(w.createFolder("Яна 😀")==WorkspaceFolderCreateStatus.CREATED&&w.createFolder("Alpha")==WorkspaceFolderCreateStatus.CREATED,"real explicit local folders created")
  Files.createDirectory(root.resolve(".hidden"));Files.createSymbolicLink(root.resolve("link"),tmp)
  Files.write(root.resolve("not-a-folder"),byteArrayOf(1))
  c(w.folders()?.names==listOf("Alpha","Тестовая папка","Яна 😀")&&w.folders()?.more==false,"safe sorted folders, no link hidden regular file")
  c(!w.existingFolder("link")&&!w.existingFolder("../outside")&&w.existingFolder("Alpha"),"existing folder lookup stays private and read only")
  val boundRoot=tmp.resolve("bounded");val bounded=LocalWorkspace(boundRoot)
  repeat(70){check(bounded.createFolder("folder-%03d".format(it))==WorkspaceFolderCreateStatus.CREATED)}
  c(bounded.folders()?.names?.size==64&&bounded.folders()?.more==true,"folder chooser bound disclosed")
  val badRoot=tmp.resolve("badroot");Files.createSymbolicLink(badRoot,root)
  c(LocalWorkspace(badRoot).folders()==null&&!LocalWorkspace(badRoot).existingFolder("Alpha"),"linked workspace root refused")
  c(w.createFolder("Alpha")==WorkspaceFolderCreateStatus.CONFLICT&&w.existingFolder("Alpha"),"existing directory not silently opened")
  c(w.createFolder("not-a-folder")==WorkspaceFolderCreateStatus.CONFLICT&&Files.readAllBytes(root.resolve("not-a-folder")).contentEquals(byteArrayOf(1)),"existing file not replaced")
  c(w.createFolder("link")==WorkspaceFolderCreateStatus.CONFLICT&&Files.isSymbolicLink(root.resolve("link")),"existing link not replaced")
  c(LocalWorkspace(badRoot).createFolder("never")==WorkspaceFolderCreateStatus.INVALID&&!Files.exists(root.resolve("never")),"linked workspace root never creates")
  c(!w.existingFolder("uncreated")&&!Files.exists(root.resolve("uncreated")),"typed open does not create missing folder")
  val folder="Тестовая папка";val name="Яна 😀.txt";val target=root.resolve(folder).resolve(name)
  val result=w.copy(folder,name,data.size.toLong(),{true},{ByteArrayInputStream(data)})
  c(result.status in setOf(WorkspaceCopyStatus.SAVED,WorkspaceCopyStatus.SAVED_WARNING)&&result.bytes==data.size.toLong(),"copy saved")
  c(result.sha256==sha&&Files.readAllBytes(target).contentEquals(data),"verified source and result")
  c(w.copy(folder,name,1,{true},{error("must not open")}).status==WorkspaceCopyStatus.CONFLICT,"existing name refused before read")
  c(Files.readAllBytes(target).contentEquals(data),"existing file retained")
  val wrong=w.copy(folder,"wrong.txt",2,{true},{ByteArrayInputStream(data)})
  c(wrong.status==WorkspaceCopyStatus.FAILED&&!Files.exists(root.resolve(folder).resolve("wrong.txt")),"size mismatch no publication")
  c(w.copy(folder,"never.txt",1,{false},{error("must not open")}).status==WorkspaceCopyStatus.CANCELLED,"early cancellation")
  var permit=true
  val cancelled=w.copy(folder,"cancel.txt",data.size.toLong(),{permit},{ByteArrayInputStream(data)}){permit=false}
  c(cancelled.status==WorkspaceCopyStatus.CANCELLED&&!Files.exists(root.resolve(folder).resolve("cancel.txt")),"cancel before publication")
  val empty=w.copy(folder,"empty.txt",0,{true},{ByteArrayInputStream(byteArrayOf())})
  c(empty.status in setOf(WorkspaceCopyStatus.SAVED,WorkspaceCopyStatus.SAVED_WARNING)&&Files.size(root.resolve(folder).resolve("empty.txt"))==0L,"empty file")
  c(w.copy(folder,"../outside",1,{true},{error("must not open")}).status==WorkspaceCopyStatus.INVALID,"copy name traversal")
  c(w.copy("missing","x",1,{true},{error("must not open")}).status==WorkspaceCopyStatus.INVALID,"copy never implicitly creates folder")
  val link=root.resolve(folder).resolve("existing-link");Files.createSymbolicLink(link,target)
  c(w.copy(folder,"existing-link",1,{true},{error("must not open")}).status==WorkspaceCopyStatus.CONFLICT,"symlink name not replaced")
  c(Files.isSymbolicLink(link)&&Files.readAllBytes(target).contentEquals(data),"symlink and target unchanged")
  val list=w.entries(folder)!!
  c(list.map{it.name}.toSet()==setOf(name,"empty.txt"),"only regular workspace files listed")
  c(Files.newDirectoryStream(root.resolve(folder)).use{paths->paths.none{it.fileName.toString().startsWith(".yrl-part-")}},"no stage leftovers")
  c(!Files.exists(tmp.resolve("outside"),LinkOption.NOFOLLOW_LINKS),"no outside file")
  val limited=LocalWorkspace(root,available={0L})
  c(limited.copy(folder,"not-enough.txt",1,{true},{error("must not open")}).status==WorkspaceCopyStatus.NO_SPACE,"reserve failure leaves source unread")
  c(!Files.exists(root.resolve(folder).resolve("not-enough.txt")),"space refusal no destination")
  val first=java.util.concurrent.atomic.AtomicReference<WorkspaceCopyResult>()
  val second=java.util.concurrent.atomic.AtomicReference<WorkspaceCopyResult>()
  val barrier=java.util.concurrent.CyclicBarrier(2)
  val one=Thread{first.set(w.copy(folder,"race.txt",1,{true},{barrier.await(3,java.util.concurrent.TimeUnit.SECONDS);ByteArrayInputStream(byteArrayOf(1))}))}
  val two=Thread{second.set(w.copy(folder,"race.txt",1,{true},{barrier.await(3,java.util.concurrent.TimeUnit.SECONDS);ByteArrayInputStream(byteArrayOf(2))}))}
  one.start();two.start();one.join(5000);two.join(5000)
  c(!one.isAlive&&!two.isAlive&&listOf(first.get(),second.get()).count{it?.status in setOf(WorkspaceCopyStatus.SAVED,WorkspaceCopyStatus.SAVED_WARNING)}==1,"one concurrent publisher")
  c(listOf(first.get(),second.get()).count{it?.status==WorkspaceCopyStatus.CONFLICT}==1,"other concurrent publisher refused")
  val original=Files.readAllBytes(root.resolve(folder).resolve("race.txt"))
  c(original.contentEquals(byteArrayOf(if(first.get().status==WorkspaceCopyStatus.CONFLICT)2 else 1)),"winner bytes retained")
  c(Files.newDirectoryStream(root.resolve(folder)).use{paths->paths.none{it.fileName.toString().startsWith(".yrl-part-")}},"concurrent stages cleaned")
  val fallback=LocalWorkspace(root,link={_,_->throw java.nio.file.AccessDeniedException("artificial link denial")})
  val copied=fallback.copy(folder,"fallback.txt",data.size.toLong(),{true},{ByteArrayInputStream(data)})
  c(copied.status in setOf(WorkspaceCopyStatus.SAVED,WorkspaceCopyStatus.SAVED_WARNING)&&copied.sha256==sha,"exclusive fallback verified")
  c(Files.readAllBytes(root.resolve(folder).resolve("fallback.txt")).contentEquals(data)&&fallback.pendingCount(folder)==0,"fallback bytes and marker cleared")
  c(fallback.copy(folder,"fallback.txt",1,{true},{error("must not open")}).status==WorkspaceCopyStatus.CONFLICT,"fallback no replacement")
  val incomplete=root.resolve(folder).resolve("fallback-cancel.txt")
  val cancelFallback=fallback.copy(folder,"fallback-cancel.txt",data.size.toLong(),{!Files.exists(incomplete)||Files.size(incomplete)==0L},{ByteArrayInputStream(data)})
  c(cancelFallback.status==WorkspaceCopyStatus.CANCELLED&&!Files.exists(incomplete)&&fallback.pendingCount(folder)==0,"cancel exclusive write cleans owned file")
  val interrupted=root.resolve(folder).resolve("interrupted.txt")
  Files.write(interrupted,byteArrayOf(9));Files.createFile(root.resolve(folder).resolve(workspacePendingMarker("interrupted.txt")))
  c(fallback.pendingCount(folder)==1&&fallback.entries(folder)!!.none{it.name=="interrupted.txt"},"interrupted pending file not counted")
  c(fallback.copy(folder,"interrupted.txt",1,{true},{error("must not open")}).status==WorkspaceCopyStatus.CONFLICT&&Files.readAllBytes(interrupted).contentEquals(byteArrayOf(9)),"pending interrupted file retained")
  val beforeFallback=Files.newDirectoryStream(root.resolve(folder)).use{it.count{p->p.fileName.toString().startsWith(".yrl-part-")}}
  c(beforeFallback==0,"fallback stages cleaned")
  val orphan=Files.createTempFile(root.resolve(folder),".yrl-part-",".tmp")
  c(fallback.pendingCount(folder)==2&&fallback.entries(folder)!!.none{it.name==orphan.fileName.toString()},"interrupted stage counted but not shown as saved")
  val selected=w.entries(folder)!!.single{it.name==name}
  c(w.copyFile(folder,selected,"Alpha",{true}){}.sha256==sha,"workspace copy has verified readback")
  c(w.editFile(folder,selected,"Alpha")==WorkspaceEdit.CONFLICT&&Files.readAllBytes(target).contentEquals(data),"workspace move refuses an occupied name")
  c(w.editFile(folder,selected,"Alpha","Новое имя.txt")==WorkspaceEdit.CHANGED&&!Files.exists(target),"workspace move under new name")
  val moved=w.entries("Alpha")!!.single{it.name=="Новое имя.txt"}
  c(w.editFile("Alpha",moved,"Alpha","Переименовано.txt")==WorkspaceEdit.CHANGED,"workspace rename")
  c(w.editFolder("Alpha",null)==WorkspaceEdit.REFUSED,"workspace nonempty folder remains")
  c(w.editFile("Alpha",w.entries("Alpha")!!.single{it.name=="Переименовано.txt"})==WorkspaceEdit.CHANGED&&
      Files.readAllBytes(root.resolve("Alpha").resolve(name)).contentEquals(data),"workspace removes only selected entry")
 }finally{Files.walk(tmp).use{it.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)}}
 println("ANDROID_LOCAL_WORKSPACE_PASS=$n")
}
