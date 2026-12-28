#!/usr/bin/env python3
"""Run an explicit allowlist of offline source/model checks; inventory native acceptance separately."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable
GIB = 1024 ** 3


def suite(folder, names):
    return [[PYTHON, "-B", "-m", "unittest", "discover", "-s", folder, "-p", name] for name in names]


# Always test the actual application localization decision in both modes,
# independent of the host's default locale or installed locale catalog.
LINUX_MATRIX = tuple((locale, optimized) for locale in ("ru_RU.UTF-8", "en_US.UTF-8") for optimized in (False, True))

def linux_model_commands():
    return [[PYTHON, "-B"] + (["-O"] if optimized else []) + ["-m", "unittest", "discover", "-s", "linux", "-p", "test_*.py"]
            for _, optimized in LINUX_MATRIX]

# No target addresses, service startup, network probes, device access or arbitrary commands.
STEPS = {
    "python-tools": ("model", [[PYTHON, "-B"] + (["-O"] if optimized else []) + ["-m", "unittest", "discover", "-s", "tools"]
                               for optimized in (False, True)], None),
    "linux-models": ("model", linux_model_commands(), None),
    "windows-abi": ("static", [[PYTHON, "-B", "tools/check_windows_client_abi.py"]], None),
    "windows-installer-model": ("model", suite("tools", ("test_windows_preview_inventory.py", "test_windows_preview_wix.py")), None),
    "deb-metadata-model": ("model", suite("tools", ("test_build_manifest.py", "test_check_glibc_floor.py", "test_verify_deb_release.py", "test_verify_bootstrap_package.py")), None),
    "rust-workspace-tests": ("native", [], "Requires separately reviewed isolated workspace test profile; not a compile-only substitute"),
    "linux-gui-installed": ("installed", [], "Requires isolated desktop and installed client"),
    "linux-files-installed": ("installed", [], "Requires isolated installed file-manager acceptance"),
    "android-jvm": ("model", [], "Requires explicitly available local Kotlin compiler and cached dependencies; see Android evidence"),
    "android-apk": ("native", [], "Requires complete offline Android/Gradle toolchain; direct Kotlin compile is not APK"),
    "android-device": ("installed", [], "Requires physical or explicitly allocated test device"),
    "windows-gui-models": ("model", [], "Requires trusted local .NET 8 SDK; standalone models only"),
    "windows-msi-installed": ("installed", [], "Requires Windows VM and actual MSI acceptance"),
    "deb-build-installed": ("installed", [], "Requires exact release build and isolated Debian install"),
    "client-server-compatibility": ("installed", [], "Requires explicitly scoped cross-platform lab and exact release identity"),
}



# Only standalone Kotlin models and their smoke tests, not Android/JNI/session code.
KOTLIN_SMOKES = {
    "DocumentTransferFlow": ("ANDROID_DOCUMENT_TRANSFER_PASS", 39),
    "RemoteFileName": ("ANDROID_REMOTE_NAME_PASS", 20),
    "LocalFilePreview": ("ANDROID_LOCAL_FILE_PREVIEW_PASS", 43),
    "PresentationPreferences": ("ANDROID_PRESENTATION_PREFS_PASS", 10),
    "NativeComponentStatus": ("ANDROID_NATIVE_COMPONENT_STATUS_PASS", 8),
    "SavedServerPresentation": ("ANDROID_SAVED_SERVER_PRESENTATION_PASS", 18),
    "SavedConnectionHistory": ("ANDROID_SAVED_CONNECTION_HISTORY_PASS", 16),
    "LocalDocumentState": ("ANDROID_LOCAL_DOCUMENT_STATE_PASS", 47),
    "LocalDesktopLayout": ("ANDROID_LOCAL_DESKTOP_LAYOUT_PASS", 12),
    "LocalTouchScene": ("ANDROID_LOCAL_TOUCH_SCENE_PASS", 48),
    "LocalWorkspace": ("ANDROID_LOCAL_WORKSPACE_PASS", 61),
    "LocalDigestComparison": ("ANDROID_LOCAL_DIGEST_COMPARISON_PASS", 12),
    "SessionOwner": (None, 8),
    "TerminalFeedback": (None, 6),
    "TerminalOpenOwner": (None, 14),
    "TerminalResizeOwner": (None, 16),
    "TerminalTextEncoding": (None, 29),
    "TransferMeter": ("ANDROID_TRANSFER_METER_PASS", 13),
    "VerifiedDocumentCopy": ("ANDROID_VERIFIED_COPY_PASS", 31),
    "VerifiedDownloadGate": ("ANDROID_VERIFIED_DOWNLOAD_GATE_PASS", 31),
}

# Ordered test inventory: source file, JVM entrypoint, marker, expected count.
# Extra regressions use existing production helpers, not fictitious source files.
KOTLIN_TESTS = {
    name: ("android/tests/" + name + "Smoke.kt",
           "org.yrl.android." + name + "SmokeKt", marker, expected)
    for name, (marker, expected) in KOTLIN_SMOKES.items()
}
KOTLIN_TESTS.update({
    "Sol2DigestSnapshotRegression": ("android/tests/Sol2DigestSnapshotRegression.kt",
        "org.yrl.android.Sol2DigestSnapshotRegressionKt", "SOL2_DIGEST_SNAPSHOT_PASS", 13),
    "Sol2DetachedDigestRegression": ("android/tests/Sol2DetachedDigestRegression.kt",
        "org.yrl.android.Sol2DetachedDigestRegressionKt", "SOL2_DETACHED_DIGEST_PASS", 24),
    "Sol2ReadbackFailureRegression": ("android/tests/Sol2ReadbackFailureRegression.kt",
        "org.yrl.android.Sol2ReadbackFailureRegressionKt", "SOL2_READBACK_FAILURE_PASS", 30),
})


def classify_smoke(text, returncode, name):
    _, _, marker, expected = KOTLIN_TESTS[name]
    if returncode != 0:
        return "FAIL"
    if marker:
        counts = re.findall(r"^" + marker + r"=(\d+)$", text, re.MULTILINE)
        return "PASS" if counts == [str(expected)] else "FAIL"
    labels = re.findall(r"^PASS (.+)$", text, re.MULTILINE)
    return "PASS" if len(labels) == expected and len(set(labels)) == expected else "FAIL"


def kotlin_commands(lib, output):
    stdlib = lib / "kotlin-stdlib-1.9.23.jar"
    compiler = lib / "kotlin-compiler-embeddable-1.9.23.jar"
    java = shutil.which("java")
    if not java or not stdlib.is_file() or not compiler.is_file():
        return []
    jar = output / "android-smokes.jar"
    jvm = [java, "-XX:ActiveProcessorCount=2", "-Djava.io.tmpdir=" + str(output),
           "-Duser.home=" + str(output)]
    src = "android/app/src/main/java/org/yrl/android/"
    names = tuple(KOTLIN_SMOKES)
    compile_cmd = jvm + ["-Xmx1g", "-cp", str(lib / "*"),
                         "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
                         "-no-stdlib", "-no-reflect", "-jvm-target", "17",
                         "-classpath", str(stdlib), "-d", str(jar)] + [
                         src + name + ".kt" for name in names] + [
                         test_source for test_source, _, _, _ in KOTLIN_TESTS.values()]
    return [compile_cmd] + [jvm + ["-Xmx256m", "-cp", os.pathsep.join(map(str, (jar, stdlib))),
                     entrypoint] for _, entrypoint, _, _ in KOTLIN_TESTS.values()]



# Standalone C# models, not the WPF app or any native/IPC bindings.
DOTNET_SMOKES = {
    "RemoteDirectorySnapshot": ("DIRECTORY_SNAPSHOT_PASS", 78),
    "TerminalTranscript": ("PTY_TRANSCRIPT_PASS", 57),
    "TransferRate": ("TRANSFER_RATE_PASS", 19),
    "LocalFileSelection": ("LOCAL_FILE_SELECTION_PASS", 33),
    "LocalCopyQueue": ("LOCAL_COPY_QUEUE_PASS", 14),
    "LocalUiText": ("LOCAL_UI_TEXT_PASS", 13),
    "UiPreferences": ("UI_PREFERENCES_PASS", 9),
    "LocalProfileMetadata": ("LOCAL_PROFILE_METADATA_PASS", 27),
    "LocalDesktopLayout": ("LOCAL_DESKTOP_LAYOUT_PASS", 10),
    "LocalDigestComparison": ("LOCAL_DIGEST_COMPARISON_PASS", 12),
}


def classify_dotnet_smoke(text, returncode, name):
    marker, expected = DOTNET_SMOKES[name]
    counts = re.findall(r"^" + marker + r"=(\d+)$", text, re.MULTILINE)
    return "PASS" if returncode == 0 and counts == [str(expected)] else "FAIL"


def dotnet_commands(sdk, output):
    dotnet = sdk / "dotnet"
    compiler = sdk / "sdk/8.0.428/Roslyn/bincore/csc.dll"
    references = sdk / "packs/Microsoft.NETCore.App.Ref/8.0.34/ref/net8.0"
    runtime = sdk / "shared/Microsoft.NETCore.App/8.0.34"
    if not dotnet.is_file() or not compiler.is_file() or not (runtime / "System.Private.CoreLib.dll").is_file() or not (references / "System.Runtime.dll").is_file():
        return []
    refs = ["/reference:" + str(path) for path in sorted(references.glob("*.dll"))]
    config = output / "model.runtimeconfig.json"
    config.write_text(json.dumps({"runtimeOptions": {"tfm": "net8.0", "framework": {
        "name": "Microsoft.NETCore.App", "version": "8.0.34"}, "rollForward": "Disable"}}) + "\n")
    commands = []
    for mode in ("debug", "optimized"):
        for name in DOTNET_SMOKES:
            dll = output / (name + "-" + mode + ".dll")
            commands += [[str(dotnet), "exec", str(compiler), "/nologo", "/noconfig",
                          "/nostdlib+", "/target:exe", "/langversion:12", "/nullable:enable",
                          "/deterministic+", "/optimize+" if mode == "optimized" else "/optimize-",
                          "/out:" + str(dll)] + refs + [
                          "windows/Yrl.Client/" + name + ".cs",
                          "windows/tests/" + name + ".Smoke/Program.cs"],
                         [str(dotnet), "exec", "--runtimeconfig", str(config), str(dll)]]
    return commands


def classify_unittest(text, returncode):
    if returncode != 0:
        return "FAIL"
    found = re.findall(r"^Ran (\d+) tests? in ", text, re.MULTILINE)
    if len(found) != 1 or int(found[0]) == 0:
        return "FAIL"
    if re.search(r"\bskipped=\d+", text):
        return "PARTIAL"
    return "PASS" if re.search(r"^OK(?:\s*)$", text, re.MULTILINE) else "FAIL"


def run_step(name, selected, output, minimum, kotlin_lib=None, dotnet_sdk=None):
    kind, commands, reason = STEPS[name]
    row = {"id": name, "scope": kind, "status": "SKIP", "commands": []}
    if not selected:
        row["reason"] = "not selected"
        return row
    if name == "android-jvm" and kotlin_lib is not None:
        commands = kotlin_commands(kotlin_lib, output)
        if not commands:
            row.update(status="BLOCKED", reason="Java or required cached Kotlin 1.9.23 jars unavailable")
            return row
    if name == "windows-gui-models" and dotnet_sdk is not None:
        if shutil.disk_usage(output).free < minimum:
            row.update(status="BLOCKED", reason="output filesystem reserve below configured floor")
            return row
        commands = dotnet_commands(dotnet_sdk, output)
        if not commands:
            row.update(status="BLOCKED", reason="required local .NET 8.0.428 compiler or 8.0.34 runtime/reference pack unavailable")
            return row
    if not commands:
        row["reason"] = reason
        return row
    for number, cmd in enumerate(commands, 1):
        if shutil.disk_usage(output).free < minimum:
            row.update(status="BLOCKED", reason="output filesystem reserve below configured floor")
            return row
        filename = f"{name}-{number}.log"
        log = output / filename
        started = time.monotonic()
        entry = {"argv": cmd, "log": filename}
        locale_env = {}
        if name == "linux-models":
            locale, optimized = LINUX_MATRIX[number - 1]
            locale_env = {"LC_ALL": locale, "LANG": locale, "LC_MESSAGES": locale}
            entry["locale"] = locale
            entry["optimized"] = optimized
        elif name == "python-tools":
            entry["optimized"] = "-O" in cmd
        try:
            with log.open("xb") as stream:
                completed = subprocess.run(cmd, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT,
                                           timeout=120, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1",
                                           "DOTNET_CLI_HOME": str(output), "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
                                           "DOTNET_NOLOGO": "1", "DOTNET_PROCESSOR_COUNT": "2", **locale_env})
            entry["returncode"] = completed.returncode
            if "unittest" in cmd:
                entry["status"] = classify_unittest(log.read_text(errors="replace"), completed.returncode)
            elif name == "android-jvm" and number > 1:
                entry["status"] = classify_smoke(log.read_text(errors="replace"), completed.returncode,
                                                 tuple(KOTLIN_TESTS)[number - 2])
            elif name == "windows-gui-models" and number % 2 == 0:
                entry["status"] = classify_dotnet_smoke(log.read_text(errors="replace"), completed.returncode,
                    tuple(DOTNET_SMOKES)[((number - 2) // 2) % len(DOTNET_SMOKES)])
            else:
                entry["status"] = "PASS" if completed.returncode == 0 else "FAIL"
        except (OSError, subprocess.TimeoutExpired) as exc:
            entry.update(status="BLOCKED", reason=type(exc).__name__)
        entry["elapsed_seconds"] = round(time.monotonic() - started, 3)
        row["commands"].append(entry)
        if name == "windows-gui-models" and number % 2 == 1 and entry["status"] != "PASS":
            row.update(status=entry["status"], reason="C# compilation failed; remaining smoke tests not executed")
            return row
        if name == "android-jvm" and number == 1 and entry["status"] != "PASS":
            row.update(status=entry["status"], reason="Kotlin compilation failed; no smoke tests executed")
            return row
    outcomes = {entry["status"] for entry in row["commands"]}
    row["status"] = next(status for status in ("FAIL", "BLOCKED", "PARTIAL", "PASS") if status in outcomes)
    return row



def source_identity(root):
    """Observe Git provenance at the supplied checkout, not a parent repository."""
    def query(*args):
        try:
            return subprocess.run(["git", "--no-optional-locks", *args], cwd=root,
                                  check=True, capture_output=True, text=True, timeout=15).stdout.strip()
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("Git history or checkout unavailable; use a complete Git checkout") from exc
    if Path(query("rev-parse", "--show-toplevel")).resolve() != root.resolve():
        raise ValueError("Git checkout root does not match the reviewed source directory")
    head = query("rev-parse", "--verify", "HEAD^{commit}")
    if not re.fullmatch(r"[a-f0-9]{40}", head):
        raise ValueError("Git HEAD is not an exact commit")
    clean = not query("status", "--porcelain", "--untracked-files=all")
    return {"head": head, "clean": clean}


def final_source_evidence(root, initial):
    try:
        final = source_identity(root)
    except ValueError as exc:
        return None, False, str(exc)
    if final != initial or not final["clean"]:
        return final, False, "source changed during checks; results are not evidence for the initial SHA"
    return final, True, None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="show scope and exclusions, execute nothing")
    parser.add_argument("--output", type=Path, help="new directory for result JSON and logs")
    parser.add_argument("--only", action="append", choices=tuple(STEPS))
    parser.add_argument("--kotlin-lib", type=Path, help="trusted local Kotlin 1.9.23 compiler lib directory; no downloads")
    parser.add_argument("--dotnet-sdk", type=Path, help="trusted local .NET 8.0.428 SDK with 8.0.34 packs; no restore/download")
    parser.add_argument("--min-free-gib", type=int, default=5)
    parser.add_argument("--subset-exit", action="store_true", help="assess only explicitly selected checks; matrix still reports omissions")
    args = parser.parse_args()
    if args.list:
        print(json.dumps({name: {"scope": s[0], "automatic": bool(s[1]), "reason": s[2]} for name, s in STEPS.items()}, indent=2))
        return 0
    if args.output is None or args.min_free_gib < 1 or (args.subset_exit and not args.only):
        parser.error("--output and positive reserve required; --subset-exit requires explicit --only")
    selected = set(args.only or STEPS)
    try:
        initial = source_identity(ROOT)
    except ValueError as exc:
        parser.error(str(exc))
    if not initial["clean"]:
        parser.error("clean checkout required for evidence")
    head = initial["head"]
    output = args.output.resolve()
    if output == ROOT or ROOT in output.parents:
        parser.error("place evidence outside the checkout")
    output.mkdir(exist_ok=False)
    rows = [run_step(name, name in selected, output, args.min_free_gib * GIB, args.kotlin_lib.resolve() if args.kotlin_lib else None, args.dotnet_sdk.resolve() if args.dotnet_sdk else None) for name in STEPS]
    counts = {status: sum(r["status"] == status for r in rows) for status in ("PASS", "FAIL", "PARTIAL", "BLOCKED", "SKIP")}
    final, valid, reason = final_source_evidence(ROOT, initial)
    summary = {"candidate": head if valid else None, "source_before": initial, "source_after": final,
               "evidence_valid": valid, "evidence_reason": reason,
               "scope": "offline source/model subset; not installed acceptance", "counts": counts,
               "overall": ("INVALIDATED" if not valid else "PASS" if counts["PASS"] == len(rows)
                           else "PARTIAL" if not counts["FAIL"] else "FAIL"), "steps": rows}
    (output / "result.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({key: summary[key] for key in ("candidate", "overall", "evidence_valid", "evidence_reason", "counts")}, indent=2))
    if not valid:
        return 3
    relevant = [row for row in rows if not args.subset_exit or row["id"] in selected]
    return 1 if any(row["status"] == "FAIL" for row in relevant) else 2 if any(row["status"] != "PASS" for row in relevant) else 0


if __name__ == "__main__":
    sys.exit(main())
