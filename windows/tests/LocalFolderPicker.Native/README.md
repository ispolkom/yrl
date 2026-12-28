# Native local destination folder fixture

Build using an exact trusted Yrl.Client.dll copied into the disposable
fixture project's input/ directory. Use the existing isolated Windows
client, with no remote native DLL and no network. Run
`dotnet FolderPickerFixture.dll`; it constructs only the local file window
and its synthetic temporary parent. First cancel the standard folder
dialog. After the fixture confirms cancellation, open the second dialog,
use the OS New folder action and create `YRL-local-folder` in the displayed
synthetic parent, then select that folder. The fixture checks the selected
destination, existence of exactly the intended new directory, preservation
of the synthetic file, and the refreshed local list. The system dialog
owns creation; the application only selects the resulting local path.

Expected `NATIVE_LOCAL_FOLDER_PASS=9`. All results and two actual WPF
captures are written to the fixture's own temporary directory. No
connection, remote input, real file copy or user profile is used.
