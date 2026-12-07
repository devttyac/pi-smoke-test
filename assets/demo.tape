Output assets/demo.gif
Set Shell "bash"
Set FontSize 14
Set Width 960
Set Height 540
Set Theme "Catppuccin Mocha"

Hide
Type "export PS1='$ '"
Enter
Type "clear"
Enter
Show

Type "python3 -I tests/test_ci_result.py"
Enter
Sleep 3s

Type "python3 -I vendor/canonical/pi-smoke/scripts/prompt_injection_smoke_test.py --mock-hardened --quiet --out-dir /tmp/pi-smoke-demo"
Enter
Sleep 3s

Hide
Type "rm -rf /tmp/pi-smoke-demo"
Enter
