"""Android shell resource coverage; no app or NativeBridge execution."""
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]/'android/app/src/main'
class AndroidMainLanguageTests(unittest.TestCase):
    def test_paired_shell_resources_and_placeholders(self):
        def read(locale):
            rows=ET.parse(ROOT/'res'/locale/'main_shell.xml').getroot(); out={a.attrib['name']:a.text for a in rows}
            self.assertEqual(len(rows),len(out));return out
        en,ru=read('values'),read('values-ru')
        refs=set(re.findall(r'R.string.(main_\w+)',(ROOT/'java/org/yrl/android/MainActivity.kt').read_text()))
        self.assertEqual(set(en),set(ru));self.assertEqual(set(en),refs)
        self.assertGreaterEqual(len(refs),154)
        for name in en:
            self.assertEqual(re.findall(r'%\d+\$[sd]',en[name]),re.findall(r'%\d+\$[sd]',ru[name]),name)
        self.assertEqual((en['main_servers'],ru['main_servers']),('Servers','Серверы'))
        self.assertEqual((en['main_security_settings'],ru['main_security_settings']),('Security settings','Настройки безопасности'))
        self.assertIn('не подтверждает',ru['main_queue_contract'])
        self.assertIn('do not confirm',en['main_queue_contract'])

    def test_local_desktop_resource_coverage(self):
        def read(locale):
            rows=ET.parse(ROOT/'res'/locale/'local_desktop.xml').getroot()
            out={row.attrib['name']:row.text for row in rows}
            self.assertEqual(len(rows),len(out))
            return out
        en,ru=read('values'),read('values-ru')
        src=(ROOT/'java/org/yrl/android/LocalDesktopPreviewActivity.kt').read_text()
        refs=set(re.findall(r'R\.string\.(local_desktop_\w+)',src))
        self.assertEqual(set(en),set(ru))
        self.assertEqual(set(en),refs)
        self.assertEqual(len(refs),34)
        for name in sorted(refs):
            with self.subTest(name=name):
                self.assertEqual(re.findall(r'%\d+\$[sd]',en[name]),re.findall(r'%\d+\$[sd]',ru[name]))
        self.assertIn('No screen capture, remote input or clipboard',en['local_desktop_boundary'])
        self.assertIn('недоступны',ru['local_desktop_boundary'])

    def test_remote_upload_requires_verified_server_no_replace_contract(self):
        source=(ROOT/'java/org/yrl/android/MainActivity.kt').read_text()
        self.assertIn('NativeBridge.createSupport(result)',source)
        self.assertIn('handle == 0L || handle != uploadSession -> ServerNoReplaceEvidence.NOT_RECEIVED',source)
        self.assertIn('NativeBridge.transportState(handle)',source)
        self.assertIn('else -> ServerNoReplaceEvidence.AUTHENTICATED_CREATE_V1',source)
        self.assertIn('if (handle == uploadSession) {',source)
        view=source[source.index('if (handle == uploadSession) {'):source.index('val status = TextView',source.index('if (handle == uploadSession) {'))]
        self.assertIn('isEnabled = false',view)
        self.assertIn('isEnabled = currentServerUploadBlock() == null',view)
        poll=source[source.index('private fun showTransportStatus('):source.index('private fun currentServerUploadBlock()')]
        self.assertLess(poll.index('if (state != lastState)'),poll.index('view.setText'))
        self.assertIn('sendButton?.isEnabled = state == 2',source)
        choose=source[source.index('private fun chooseDocument('):source.index('private fun chooseVerifiedDestination(')]
        start=source[source.index('private fun beginTransfer('):]
        guard='direction == DocumentDirection.UPLOAD && currentServerUploadBlock() != null'
        self.assertIn(guard,choose)
        callback=source[source.index('override fun onActivityResult('):source.index('private fun beginTransfer(')]
        self.assertLess(callback.index('chosen.direction == DocumentDirection.UPLOAD && currentServerUploadBlock() != null'),callback.index('beginTransfer(chosen.session'))
        self.assertLess(start.index(guard),start.index('preparingTransfer = true'))
        for locale in ('values','values-ru'):
            entries={row.attrib['name']:row.text for row in ET.parse(ROOT/'res'/locale/'main_shell.xml').getroot()}
            self.assertIn('main_upload_no_replace_unverified',entries)

    def test_remote_transfer_only_updates_changed_progress(self):
        source=(ROOT/'java/org/yrl/android/MainActivity.kt').read_text()
        start=source.index('NativeTransferDecision.POLL ->',source.index('private fun pollTransfer('))
        poll=source[start:source.index('NativeTransferDecision.EXPORT_DOWNLOAD ->',start)]
        self.assertIn('if (!status.text.contentEquals(detail)) status.text = detail',poll)
        self.assertIn('if (isIndeterminate != indeterminate) isIndeterminate = indeterminate',poll)
        self.assertIn('if (percent != null && progress != percent) progress = percent',poll)

    def test_dynamic_results_keep_uncertainty_and_boundaries(self):
        def read(locale):
            return {row.attrib['name']:row.text for row in ET.parse(ROOT/'res'/locale/'main_shell.xml').getroot()}
        en,ru=read('values'),read('values-ru')
        for lang,text in [('en',en),('ru',ru)]:
            with self.subTest(lang=lang):
                self.assertIn('%1$d',text['main_uploaded_bytes'])
                self.assertIn('%1$d',text['main_transfer_server_failed'])
                self.assertIn('%1$s',text['main_delete_name'])
        self.assertIn('server size unknown',en['main_resize_unconfirmed'])
        self.assertIn('размер сервера неизвестен',ru['main_resize_unconfirmed'])
        self.assertIn('incomplete document may remain',en['main_copy_uncertain'])
        self.assertIn('Nothing written',en['main_copy_conflict'])
        self.assertIn('Запись отменена',ru['main_copy_conflict'])
        self.assertIn('проверьте документ',ru['main_copy_uncertain'])
        for key in ('main_upload_outcome_uncertain','main_upload_status_unavailable'):
            self.assertIn('do not retry automatically',en[key])
            self.assertIn('не повторяйте автоматически',ru[key])
        self.assertIn('Может остаться пустой или неполный документ',ru['main_copy_uncertain'])
        source=(ROOT/'java/org/yrl/android/MainActivity.kt').read_text()
        self.assertNotIn('Input not sent: ${error.message}',source)
        self.assertIn('R.string.main_input_unicode',source)
        self.assertIn('R.string.main_input_limit',source)

    def test_generated_local_name_annotation_labels(self):
        def read(locale):
            return {row.attrib['name']:row.text for row in ET.parse(ROOT/'res'/locale/'local_files.xml').getroot() if row.tag=='string'}
        en,ru=read('values'),read('values-ru')
        self.assertEqual((en['local_files_name_unavailable'],ru['local_files_name_unavailable']),('name unavailable','имя недоступно'))
        self.assertEqual((en['local_files_name_shortened'],ru['local_files_name_shortened']),('name shortened for display','имя сокращено для отображения'))
        src=(ROOT/'java/org/yrl/android/LocalFilePreviewActivity.kt').read_text()
        self.assertIn('LocalFilePreview.presentedName(canonical',src)
        self.assertIn('state.displayedName(row)',src)

    def test_dynamic_connect_and_catalog_use_shared_localized_presentation(self):
        path=ROOT/'java/org/yrl/android'
        main=(path/'MainActivity.kt').read_text()
        local=(path/'LocalFilePreviewActivity.kt').read_text()
        common=(path/'CatalogSizeText.kt').read_text()
        self.assertIn('panel(getString(R.string.main_connect_title, profile(index).getString("name")))',main)
        self.assertNotIn('panel("Connect',main)
        self.assertIn('?: getString(R.string.main_public_key_unavailable)',main)
        self.assertIn('name ?: getString(R.string.main_default_download_name)',main)
        self.assertIn('catalogSizeLabel(LocalFilePreview.remoteSize(kind, parts[2]))',main)
        self.assertIn('catalogSizeLabel(row.size)',local)
        self.assertIn('catalogSizeLabel(bytes, exact = false)',main)
        self.assertNotIn('$size B',main)
        self.assertNotIn('parts[2].toLongOrNull() ?: 0L',main)
        self.assertIn('resources.configuration.locales[0]',common)
        self.assertIn('R.array.local_files_size_units',common)
        self.assertIn('R.string.local_files_size_display',common)
        self.assertIn('R.string.local_files_size_unknown',common)
        for locale,heading,unavailable in [('values','Connect · %1$s','unavailable'),('values-ru','Подключение · %1$s','недоступен')]:
            resources={row.attrib['name']:row.text for row in ET.parse(ROOT/'res'/locale/'main_shell.xml').getroot()}
            self.assertEqual(resources['main_connect_title'],heading)
            self.assertEqual(resources['main_public_key_unavailable'],unavailable)
            self.assertIn('%1$s',resources['main_connect_title'])

    def test_no_unreviewed_literal_main_shell_ui_calls(self):
        source=(ROOT/'java/org/yrl/android/MainActivity.kt').read_text()
        # These are data-only labels or composed localized dynamic status.
        expected={'label("${p.getString("host")}:${p.getInt("tcp")}")',
                  'label("${it.name} · ${it.endpoint()}")'}
        observed=set(re.findall(r'(?:panel|label|button|field|message|askName)\("[^\n]*"\)',source))
        self.assertEqual(observed,expected)
        self.assertNotRegex(source,r'\.set(?:Title|Message|PositiveButton|NegativeButton|NeutralButton)\("')

    def test_existing_activity_preferences_have_one_process_snapshot(self):
        path=ROOT/'java/org/yrl/android'
        main=(path/'MainActivity.kt').read_text();shared=(path/'PresentationActivity.kt').read_text()
        self.assertIn('button(getString(R.string.main_appearance_settings)) { showAppearanceSettings() }',main)
        self.assertIn('AndroidPresentationSession.save(this,PresentationPreferences(selectedLanguage,selectedTheme))',main)
        self.assertNotIn('getPreferences(0).edit().putBoolean("dark"',main)
        self.assertIn('putString("language", value.language).putString("theme", value.theme).commit()',shared)
        self.assertIn('getSharedPreferences("MainActivity", Context.MODE_PRIVATE).getBoolean("dark", true)',shared)
        self.assertIn('current?.let { return it }',shared)
        self.assertIn('state(base).startup.localeTag()',shared)
        for name in ('MainActivity','LocalFilePreviewActivity','LocalDesktopPreviewActivity','LocalDigestComparisonActivity'):
            self.assertIn(f'class {name} : PresentationActivity()', (path/f'{name}.kt').read_text())
        self.assertNotIn('NativeBridge', shared)


    def test_favorites_only_reorders_the_view_and_saves_explicitly(self):
        main=(ROOT/'java/org/yrl/android/MainActivity.kt').read_text()
        self.assertIn('SavedServerPresentation.indices(', main)
        self.assertIn('for (i in visible)', main)
        self.assertIn('if (index >= 0 && favorite(p)) updated.put("favorite", true)', main)
        self.assertIn('if (!sessionOwner.busy && updateProfiles(profileListWith(index, null)))', main)
        self.assertIn('state.put("profiles", original)', main)
        self.assertIn('R.string.main_profile_save_failed', main)
        self.assertNotIn('profiles().remove(index)', main)
        self.assertNotIn('profiles().put(index, updated)', main)


    def test_profile_search_is_local_and_names_only(self):
        main=(ROOT/'java/org/yrl/android/MainActivity.kt').read_text()
        render=main.split('fun renderProfileResults()',1)[1].split('renderProfileResults()\n        search.addTextChangedListener',1)[0]
        self.assertIn('snapshot.map { it.getString("name") }, profileSearch', render)
        self.assertIn('profile(i) === p', render)
        self.assertIn('R.string.main_profile_search_empty', render)
        for forbidden in ('NativeBridge', 'save()', 'updateProfiles', 'showLogin'):
            self.assertNotIn(forbidden, render)

    def test_profile_without_identity_does_not_offer_connect(self):
        main=(ROOT/'java/org/yrl/android/MainActivity.kt').read_text()
        profile=main.split('private fun showProfile(index: Int)',1)[1].split('private fun showConnect(',1)[0]
        guard='state.optString("identity").isEmpty() -> label(getString(R.string.main_enroll_first))'
        self.assertIn(guard,profile)
        self.assertLess(profile.index(guard),profile.index('else -> button(getString(R.string.main_connect))'))
        connect=main.split('private fun showConnect(index: Int)',1)[1]
        self.assertIn('if (state.optString("identity").isEmpty()) { message(getString(R.string.main_enroll_first)); return }',connect)

    def test_missing_native_keeps_main_local_navigation_and_refuses_connect(self):
        main=(ROOT/'java/org/yrl/android/MainActivity.kt').read_text()
        bridge=(ROOT/'java/org/yrl/android/NativeBridge.kt').read_text()
        home=main.split('private fun showServers()',1)[1].split('private fun showEdit(',1)[0]
        self.assertIn('if (!NativeBridge.available)',home)
        self.assertLess(home.index('if (!NativeBridge.available)'),home.index('NativeBridge.generateIdentity()'))
        self.assertIn('LocalFilePreviewActivity::class.java',home)
        self.assertIn('showAppearanceSettings()',home)
        profile=main.split('private fun showProfile(',1)[1].split('private fun showConnect(',1)[0]
        self.assertIn('!NativeBridge.available -> label',profile)
        connect=main.split('private fun showConnect(',1)[1].split('private fun showSession()',1)[0]
        self.assertLess(connect.index('if (!NativeBridge.available)'),connect.index('NativeBridge.connect('))
        self.assertIn('NativeComponentStatus.check(',bridge)
        self.assertIn('{ buildCapabilities().isNotBlank() }',bridge)

    def test_connection_history_is_metadata_only_and_owned_success(self):
        main=(ROOT/'java/org/yrl/android/MainActivity.kt').read_text()
        self.assertIn('if (!alive.get() || !sessionOwner.complete(attempt, result > 0L))',main)
        self.assertIn('diagnostic = getString(R.string.main_connected)\n                        recordAcceptedConnection(index)',main)
        self.assertEqual(main.count('recordAcceptedConnection(index)'),1)
        self.assertIn('JSONObject().put("profile_id", it.profileId).put("time", it.timestampMillis)',main)
        self.assertIn('listOf("host", "tcp", "udp", "spa", "gate", "executor").all',main)
        self.assertIn('if (originalHistory == null) state.remove("connection_history")',main)
        self.assertIn('if (saveHistory(emptyList())) showHistory()',main)
        view=main.split('private fun showHistory()',1)[1].split('private fun hex(',1)[0]
        self.assertNotIn('NativeBridge',view)
        self.assertNotIn('showConnect(',view)


    def test_local_touch_canvas_never_calls_native_or_remote_input(self):
        path=ROOT/'java/org/yrl/android'
        activity=(path/'LocalDesktopPreviewActivity.kt').read_text()
        model=(path/'LocalTouchScene.kt').read_text()
        self.assertIn('private val scene = LocalTouchScene()',activity)
        self.assertIn('override fun onPause()',activity)
        self.assertIn('stopScene()',activity)
        self.assertIn('scene.setInteraction(!scene.enabled)',activity)
        self.assertIn('IME_FLAG_NO_PERSONALIZED_LEARNING',activity)
        self.assertIn('setLines(if(landscape)2 else 4)',activity)
        self.assertIn('R.string.local_desktop_scale',activity)
        for prohibited in ('NativeBridge','AccessibilityService','MediaProjection','Runtime.getRuntime','Socket','InputManager'):
            self.assertNotIn(prohibited,activity+model)
        self.assertIn('if(!enabled)return false',model)
        self.assertIn('scene.createFolder()',activity);self.assertIn('scene.copySelected()',activity);self.assertIn('scene.pasteObject()',activity)
        self.assertIn('actions.add(R.string.local_desktop_interaction_disable',activity);self.assertIn('copiedShape=null',model)
        self.assertIn('localActionsDialog?.dismiss();localActionsDialog=null',activity);self.assertIn('localActionsDialog!=null',activity)
        self.assertNotIn('java.nio.file',model);self.assertNotIn('ClipboardManager',activity)


    def test_local_workspace_uses_explicit_private_destination(self):
        path=ROOT/'java/org/yrl/android'
        activity=(path/'LocalFilePreviewActivity.kt').read_text()
        model=(path/'LocalWorkspace.kt').read_text()
        self.assertIn('LocalWorkspace(filesDir.toPath().resolve("yrl-local-workspace"))',activity)
        self.assertIn('setMessage(getString(R.string.local_workspace_confirm,rows.size,folder))',activity)
        self.assertIn('Files.createLink(dest,stage)',model)
        self.assertIn('StandardOpenOption.CREATE_NEW',model)
        self.assertIn('workspacePendingMarker',model)
        self.assertNotIn('REPLACE_EXISTING',model)
        self.assertNotIn('openOutputStream(',activity)
        self.assertIn('digestLocalDocument(size,allowed)',model)
        self.assertIn('workspaceFolder=workspaceFolder',activity)
        self.assertIn('digest.text=""; clearCopyPresentation(); renderNames(); status.text=selectionStatus()',activity)
        self.assertIn('showQueueTotals(snapshot)',activity);self.assertIn('workspaceStagingFraction(bytes,size)',activity);self.assertIn('totals.finished(size,null)',activity)
        self.assertIn('else copyStatus.text=getString(R.string.local_workspace_folder_error)',activity)
        browse=activity[activity.index('private fun browseWorkspaceFolders()'):activity.index('private fun copyPlan()')]
        self.assertIn('workspace.folders()',browse);self.assertIn('workspace.existingFolder(name)',browse);self.assertNotIn('createFolder',browse)
        self.assertIn('if(++visited>4096)',model);self.assertIn('if(names.size>64)',model)
        self.assertIn('workspaceChooserDialog?.dismiss();workspaceConfirmDialog?.dismiss()',activity)
        self.assertIn('if(!closed&&state.idle&&workspaceFolder==folder',activity)
        def res(locale):
            root=ET.parse(ROOT/'res'/locale/'local_files.xml').getroot()
            return {a.attrib['name']:a.text for a in root if a.tag=='string' and a.attrib['name'].startswith('local_workspace_')}
        en,ru=res('values'),res('values-ru')
        refs=set(re.findall(r'R.string.(local_workspace_\w+)',activity))
        self.assertEqual(set(en),set(ru));self.assertEqual(set(en),refs)
        for key in en:self.assertEqual(re.findall(r'%\d+\$[sd]',en[key]),re.findall(r'%\d+\$[sd]',ru[key]))

    def test_workspace_create_and_open_are_distinct_explicit_actions(self):
        path=ROOT/'java/org/yrl/android'
        activity=(path/'LocalFilePreviewActivity.kt').read_text()
        model=(path/'LocalWorkspace.kt').read_text()
        self.assertIn('fun createFolder(name:String)',model)
        self.assertIn('WorkspaceFolderCreateStatus.CONFLICT',model)
        self.assertNotIn('fun openOrCreate(',model)
        self.assertIn('folderCreate=Button(this)',activity)
        self.assertIn('workspace.createFolder(name)',activity)
        self.assertIn('workspace.existingFolder(name)',activity)
        self.assertIn('local_workspace_folder_conflict',activity)
        self.assertIn('folderCreate.isEnabled=state.idle',activity)

    def test_artificial_gesture_lifetime_is_invalidated_on_revocation(self):
        path=ROOT/'java/org/yrl/android'
        activity=(path/'LocalDesktopPreviewActivity.kt').read_text()
        model=(path/'LocalTouchScene.kt').read_text()
        self.assertIn('fun acceptsGesture(token:Long)',model)
        self.assertIn('gestureRevision+=1',model)
        self.assertIn('fun cancelPendingGestures()',activity)
        self.assertIn('gestureToken=null',activity)
        self.assertIn('gestures.onTouchEvent(cancel);scaleDetector.onTouchEvent(cancel)',activity)
        self.assertIn('if(!acceptsCurrentGesture())return false',activity)
        self.assertIn('scene.reset();localActionsDialog?.dismiss();localActionsDialog=null',activity)
        self.assertIn('canvasView.cancelPendingGestures()',activity)

    def test_artificial_note_field_and_model_share_unicode_limit(self):
        path=ROOT/'java/org/yrl/android'
        activity=(path/'LocalDesktopPreviewActivity.kt').read_text()
        model=(path/'LocalTouchScene.kt').read_text()
        self.assertIn('LOCAL_NOTE_LIMIT=256',model)
        self.assertIn('fun localNoteInsertionLength',model)
        self.assertIn('android.text.InputFilter',activity)
        self.assertIn('localNoteInsertionLength(source,start,end,dest,dstart,dend)',activity)
        self.assertIn('localNoteInsertionLength(value,0,value.length,"",0,0)',model)

    def test_local_queue_uses_normalized_results_and_separate_skipped_count(self):
        source=(ROOT/'java/org/yrl/android/LocalFilePreviewActivity.kt').read_text()
        self.assertIn('if(signal.isCanceled||stopQueue)',source)
        self.assertLess(source.index('val result=normalizeWorkspaceCopyResult(size,observed)'),source.index('outcomes.add(row to result)'))
        self.assertIn('stopQueue=workspaceStopsQueue(result)',source)
        self.assertIn('totals.processed,totals.skipped,totals.warnings,totals.uncertain',source)
        for locale in ('values','values-ru'):
            entries={row.attrib['name']:row.text for row in ET.parse(ROOT/'res'/locale/'local_files.xml').getroot() if row.tag=='string'}
            self.assertEqual(re.findall(r'%\d+\$[sd]',entries['local_workspace_queue_totals']),['%1$d','%2$d','%3$s','%4$s','%5$d','%6$d','%7$d','%8$d'])
            self.assertIn('local_workspace_no_retry',entries)

    def test_local_queue_progress_and_cancel_are_outside_scrolling_workspace(self):
        activity=(ROOT/'java/org/yrl/android/LocalFilePreviewActivity.kt').read_text()
        self.assertIn('transferFooter=LinearLayout(this)',activity)
        self.assertIn('frame.addView(transferFooter)',activity)
        self.assertIn('transferFooter.addView(queueProgress)',activity)
        self.assertIn('transferFooter.addView(copyProgress)',activity)
        self.assertNotIn('workspacePanel.addView(copyProgress)',activity)
        self.assertNotIn('workspacePanel.addView(queueProgress)',activity)
        self.assertIn('showActiveCopyStatus(',activity)
        self.assertIn('copyCancel.visibility=View.GONE',activity)
        self.assertIn('transferFooter.visibility=View.GONE',activity)
