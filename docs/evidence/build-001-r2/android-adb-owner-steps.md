# Physical Android ADB access for R2

Run only when the intended test phone is connected and unlocked. Keep USB debugging authorization limited to this lab computer; do not disable Android security controls.

```bash
lsusb
/tmp/yrl-android-sdk/platform-tools/adb devices -l
```

If the phone shows `no permissions`, note its `vvvv:pppp` USB ID from `lsusb` and use the actual four-digit vendor ID in a dedicated udev rule. This changes only access to that USB vendor, not host networking.

```bash
printf 'SUBSYSTEM=="usb", ATTR{idVendor}=="vvvv", MODE="0660", GROUP="plugdev", TAG+="uaccess"\n' | sudo tee /etc/udev/rules.d/70-yrl-lab-android.rules
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=usb
```

Unplug and reconnect the device, accept the phone's USB debugging prompt, then run:

```bash
/tmp/yrl-android-sdk/platform-tools/adb kill-server
/tmp/yrl-android-sdk/platform-tools/adb devices -l
/tmp/yrl-android-sdk/platform-tools/adb shell getprop ro.product.cpu.abi
/tmp/yrl-android-sdk/platform-tools/adb shell getprop ro.build.version.release
```

Do not paste private keys or passwords into a log or Git. If the device remains unauthorized, recheck its on-screen prompt and the USB data cable. Remove the dedicated udev rule after lab testing if it is no longer needed.
