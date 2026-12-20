# Connect Windows PowerShell to a Linux VPS with SSH

Use this guide after creating or reinstalling an Ubuntu or Debian VPS. **If the Windows key still exists, reuse it.** Reinstalling Linux removes the server's copy of your authorized public key unless the provider injects it again. The reinstall can also generate a new **server host key**, even if the IP address stays the same. Neither change requires a new Windows key pair.

**After a rebuild:** copy the one-line public key on Windows → add it to the correct Linux account in the hosting provider's console → verify the new server fingerprint → connect from PowerShell. Bitvise and the Windows SSH agent are optional.

## 1. Windows PowerShell: find and copy the one-line public key

Open **PowerShell on your PC**, not a terminal inside the VPS. A prompt like `PS C:\Windows\System32>` is fine; the commands use your Windows profile, not the current directory. Set the connection details once per PowerShell window:

```powershell
$vpsHost = '209.74.87.248'
$vpsPort = 22
$vpsUser = 'root'
$key = Join-Path $env:USERPROFILE '.ssh\postline-staging-openssh'

Get-Command ssh.exe, ssh-keygen.exe
Test-Path -LiteralPath $key -PathType Leaf
Test-Path -LiteralPath "$key.pub" -PathType Leaf
```

- **Host and port:** Confirm both in the hosting panel. Use the new IP if it changed, and replace `22` if the provider assigned another port.
- **Linux username:** The previous VPS used `root`. Use it only if the rebuilt VPS is configured for direct root logins with keys. If the provider specifies `ubuntu`, `debian`, or a different user, change `$vpsUser` accordingly. Do not enable root SSH just to use this example.
- **Key path:** `$key` must name the private **file**, not the `.ssh` folder. `$env:USERPROFILE` avoids guessing your Windows username or missing the `\.ssh\` part of the path.

If both `Test-Path` commands print `True`, run:

```powershell
Get-Content -LiteralPath "$key.pub"
Get-Content -LiteralPath "$key.pub" | Set-Clipboard
```

The first command **shows the one-line key**; the second **copies it**. For the Ed25519 staging key it looks like `ssh-ed25519 AAAAC3... postline-staging`. Copy the real line, not this example. The long middle part is the key, and the last part is an optional label. A line may wrap visually in the terminal; it must still be pasted as **one line**. `SHA256:...` by itself is a fingerprint, not a key you can paste.

| Item | What it does | Where it goes |
| --- | --- | --- |
| Private key (`$key`, no `.pub`) | Proves you are the user who owns the key | Stays on Windows; never upload, paste, share, or commit it |
| Public key (`$key.pub`) | Lets Linux recognize that private key | Goes in the target account's `~/.ssh/authorized_keys` or the provider's **SSH public key** field |
| Private key passphrase | Unlocks the key file on your PC | Enter locally when OpenSSH or `ssh-add` asks; it is not the Linux login password |
| VPS host key / fingerprint | Proves you reached the intended server | Get the fingerprint from the provider console; Windows saves the accepted host key in `%USERPROFILE%\.ssh\known_hosts` |

**Missing a file?** See [Recover, create, or export a key](#recover-create-or-export-a-key), then return here. If the public file starts with `---- BEGIN SSH2 PUBLIC KEY ----`, it is not the one-line OpenSSH format. Re-export it or derive it from the OpenSSH private key. A private key starts with a header such as `-----BEGIN OPENSSH PRIVATE KEY-----`; never paste that into the VPS. A valid key of another type may start with `ecdsa-sha2-...` or `ssh-rsa` instead of `ssh-ed25519`. Do not edit the prefix by hand.

## 2. VPS provider console: authorize the key for the login user

Open your hosting provider's **web console**, sometimes called **Console**, **VNC**, or **Serial Console**. It works without a working SSH login. If the provider already injected this exact public key for the correct Linux account during reinstall, you can skip the edit below. If you already have a trusted, authenticated Bitvise terminal **to the rebuilt server**, you can use it for the edit instead. Keep a working console open until PowerShell SSH succeeds.

In the **Linux console**, run:

```bash
id -un
printf '%s\n' "$HOME"
```

The account must be the one you want `$vpsUser` to name. `root` usually has `/root`; `ubuntu` usually has `/home/ubuntu`. If the console is root but the provider's SSH account is `ubuntu`, run `sudo -iu ubuntu` first and confirm again with `id -un`. Substitute the actual account if different. Putting the key in `/root/.ssh/authorized_keys` does not authorize `ubuntu`.

Run as the **intended Linux login user**:

```bash
umask 077
mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
touch "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"
nano "$HOME/.ssh/authorized_keys"
```

1. Paste the copied **public** key on a new line. Use the provider console's clipboard/paste control if normal paste does not work. Preserve existing entries. Do not add the same key twice.
2. In Nano press **Ctrl+O**, **Enter** to save, then **Ctrl+X** to exit. If Nano is unavailable, use `vi "$HOME/.ssh/authorized_keys"`: press **G** to reach the bottom, **o** to add a line, paste the key, press **Esc**, type `:wq`, and press **Enter**.
3. If you want to confirm the right key is installed, compare the `SHA256:` fingerprint from `ssh-keygen -E sha256 -lf "$HOME/.ssh/authorized_keys"` on Linux with `ssh-keygen.exe -E sha256 -lf "$key.pub"` on Windows. The Linux file may list multiple keys. This is the **user key** check, not the **server** check in the next section.

You do not need to restart SSH after editing `authorized_keys`. If neither the provider's console nor a previously authorized connection works, use the provider's key-injection or access-recovery feature. You cannot add an SSH key over a connection that has not authenticated yet.

## 3. Verify the server's identity after the rebuild

In the **trusted VPS provider console**, run the following and note the full `SHA256:...` fingerprint and the `ED25519` type:

```bash
ssh-keygen -E sha256 -lf /etc/ssh/ssh_host_ed25519_key.pub
```

This fingerprint identifies **the server**, not your Windows log-in key. If the file is unavailable, confirm the VPS has finished provisioning or use another host-key type whose fingerprint you can verify in the trusted console. The first-connection command below specifically requests the Ed25519 host key so the fingerprint is easy to compare.

In **Windows PowerShell**, check whether OpenSSH remembers this host:

```powershell
$knownHost = if ($vpsPort -eq 22) { $vpsHost } else { "[${vpsHost}]:$vpsPort" }
ssh-keygen.exe -F $knownHost
```

**Only if this is a confirmed rebuild or intentional host-key change**, you have the new fingerprint from the provider console, and a stale entry is present, remove the entry for this address and port:

```powershell
ssh-keygen.exe -R $knownHost
```

If you have never connected to this IP and port, skip removal. If you get an unexpected `REMOTE HOST IDENTIFICATION HAS CHANGED!` warning after a normal reboot or on a server you did not rebuild, **stop and investigate**. Do not delete the entire `known_hosts` file, disable host-key checking, or trust a fingerprint from an unverified network scan.

## 4. Windows PowerShell: test and open SSH

In the PowerShell window where you set the variables, run:

```powershell
$target = "${vpsUser}@${vpsHost}"
ssh.exe -o StrictHostKeyChecking=ask -o HostKeyAlgorithms=ssh-ed25519 -o FingerprintHash=sha256 -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o ForwardAgent=no -p $vpsPort -i $key $target 'id -un'
```

- **First connection:** Compare the prompt's `SHA256:` fingerprint character for character with the **server** fingerprint from section 3. Type `yes` only if they match. If they differ, type `no` and check the hosting panel and console. Once a matching host key is saved, repeat logins do not normally show this prompt.
- **Passphrase:** If asked for the passphrase for key `C:\...`, enter the passphrase you set for the private key. Nothing may appear as you type. This test allows only public-key authentication; it is not asking for the server account's password.
- **Success:** The command prints the Linux user you selected (for example `root` or `ubuntu`) and returns you to PowerShell. `id -un` runs on the VPS, not on Windows.

For later interactive logins, use strict host-key checking to require the already verified host key:

```powershell
ssh.exe -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o ForwardAgent=no -p $vpsPort -i $key $target
```

Once connected, try `id -un`, `hostname`, and `cat /etc/os-release` on the **VPS**. Type `exit` to return to Windows. The connection is ready when the one-command check succeeds and the interactive login shows the expected account and Linux host.

## Recover, create, or export a key

### The OpenSSH private file exists, but the `.pub` file is missing

Run in **Windows PowerShell**. `-y` derives the matching public key; it does not print or change the private key. Enter the passphrase locally if prompted. This refuses to overwrite an existing `.pub` file.

```powershell
if (Test-Path -LiteralPath "$key.pub") { throw 'Public key file already exists. Inspect it before replacing it.' }
$publicKey = ssh-keygen.exe -y -f $key
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($publicKey)) { throw 'Could not derive the public key. Check the private key path, format, and passphrase.' }
Set-Content -LiteralPath "$key.pub" -Value $publicKey -Encoding ascii
Get-Content -LiteralPath "$key.pub" | Set-Clipboard
```

### No usable private key: create a new Ed25519 key in PowerShell

Start with `$key` set as in section 1. If either `$key` or `$key.pub` already exists, pick a new filename with `$key = Join-Path $env:USERPROFILE '.ssh\postline-staging-new'` before running the block below. Never overwrite a working key. A lost private key cannot be restored from its public key; if the old key is lost or compromised, remove that public key from servers that still trust it once you have a working replacement or console access.

```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.ssh" | Out-Null
if ((Test-Path -LiteralPath $key) -or (Test-Path -LiteralPath "$key.pub")) { throw 'That key name is in use. Set $key to a different filename first.' }
ssh-keygen.exe -t ed25519 -f $key -C 'postline-staging'
```

Set a strong passphrase when prompted. Confirm that both files were created, then run the two `Get-Content` commands in section 1 using this same `$key`. If you chose a different filename, use it in future PowerShell windows too. If `Get-Command` could not find OpenSSH, install **OpenSSH Client** (not Server) from Windows Optional Features, or run `Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0` in Administrator PowerShell. Open a normal PowerShell afterward and rerun `Get-Command ssh.exe, ssh-keygen.exe`.

### Bitvise: reuse or create a key, then export for Windows OpenSSH

1. In **Bitvise SSH Client**, open **Login → Client key manager**. Select the existing staging key. If you need a new one and prefer Bitvise, use **Generate New**, choose **Ed25519**, and give it a recognizable label.
2. Select that key and choose **Export → Export private key**. Choose **OpenSSH** (the newer private-key format if offered), protect the export with a passphrase, and save it under your Windows profile as `.ssh\postline-staging-openssh`, with no `.pub` extension. A Bitvise `.bkp` backup is not an OpenSSH private key; renaming it does not convert it. Use a fresh name rather than overwriting a working file.
3. Export the **public key** for the **same entry** in **OpenSSH** format. Save it next to the private file with `.pub` added, or use the PowerShell recovery command above to derive it. Go back to section 1 and copy the one-line public key. If you changed the filename, update `$key` first.
4. To use Bitvise itself, enter the same host, port, and Linux username in **Login**, select its public-key authentication method and your client key, then compare its server fingerprint against the provider console before accepting it. A Bitvise session does not log PowerShell in; the exported key is what lets Windows OpenSSH authenticate separately.

## Optional: use the Windows SSH agent

You do not need the agent for a normal login. Use it if you want repeat connections or a noninteractive `BatchMode` check without entering the passphrase each time. Agent forwarding is not required; the remote server does not need access to your Windows agent.

If `Get-Service ssh-agent` shows the service is stopped or disabled, start it in **Administrator PowerShell**:

```powershell
Set-Service -Name ssh-agent -StartupType Manual
Start-Service -Name ssh-agent
Get-Service -Name ssh-agent
```

Back in **normal PowerShell under the account that owns the key**, set `$key` as in section 1 if this is a new window, then run:

```powershell
ssh-add.exe $key
ssh-add.exe -l
```

`Identity added` confirms loading. `ssh-add.exe -l` lists the agent's fingerprints; the staging key should match `ssh-keygen.exe -E sha256 -lf "$key.pub"`. After the **server fingerprint has already been verified and saved**, use:

```powershell
$target = "${vpsUser}@${vpsHost}"
ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o ForwardAgent=no -p $vpsPort -i $key $target 'id -un'
```

`BatchMode=yes` does not prompt. If the interactive check works but this fails, verify the agent is running and holds the matching identity for the Windows account actually running `ssh.exe`. Do the first trusted connection interactively; batch mode cannot accept a new host key for you.

## Optional: connect with one short command

After the first verified login, open your Windows `%USERPROFILE%\.ssh\config` in a text editor. This file is named `config`, **not** `config.txt`. To open it from PowerShell without adding a `.txt` extension:

```powershell
$config = Join-Path $env:USERPROFILE '.ssh\config'
if (-not (Test-Path -LiteralPath $config)) { New-Item -ItemType File -Path $config | Out-Null }
notepad.exe $config
```

Add this block, adjusting the address, username, port and key filename. Preserve any existing entries and put the specific block before general `Host *` defaults.

```sshconfig
Host postline-staging
    HostName 209.74.87.248
    Port 22
    User root
    IdentityFile ~/.ssh/postline-staging-openssh
    IdentitiesOnly yes
    PreferredAuthentications publickey
    StrictHostKeyChecking yes
    ForwardAgent no
```

```powershell
ssh.exe postline-staging
```

## Troubleshooting

| What you see | What to check |
| --- | --- |
| `Permission denied (publickey,password)` | The server answered, but login did not succeed. Check the target Linux username, compare the Windows public key fingerprint with that user's `authorized_keys` in the provider console, and check that `-i` points to the matching private file. `ssh-add` reporting `Identity added` does **not** authorize a key on the VPS. If the image blocks root SSH, use its configured non-root account. |
| `Load key ... invalid format` | Check that the file passed to `-i` is the OpenSSH **private** key, not a `.pub` file or a Bitvise `.bkp`. Re-export or create a fresh key if needed. |
| `Host key verification failed` | Use section 3 to verify the server fingerprint. If you used `BatchMode=yes` before saving the host key, do the trusted interactive check first. |
| `Connection timed out` or `Connection refused` | Confirm the IP and SSH port in the hosting panel, run the Windows connectivity check below, and inspect the provider firewall and SSH service from the provider console. Do not open unrelated ports. |
| PowerShell treats the target as a link or prints a parsing error | Use plain `user@IP` text, or use `$target` exactly as above. Do not paste Markdown link wrappers or the `PS C:\...>` prompt. |

**Windows PowerShell — test connectivity or show which key is offered:**

```powershell
Test-NetConnection -ComputerName $vpsHost -Port $vpsPort
ssh.exe -v -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o ForwardAgent=no -p $vpsPort -i $key $target 'id -un'
```

`TcpTestSucceeded : True` means the port is reachable, not that login works. In SSH debug output, look for `Offering public key` and `Server accepts key`. The output can include local usernames and paths; redact those if sharing logs. Never share a private key or passphrase.

**Linux provider console — check permissions and SSH logs:**

```bash
ls -ld "$HOME" "$HOME/.ssh" "$HOME/.ssh/authorized_keys"
sudo systemctl status ssh --no-pager
sudo journalctl -u ssh -n 50 --no-pager
```

Run the first command as the target account. The `.ssh` directory should be mode `700`, and `authorized_keys` should be mode `600` and owned by that account. Run the last two commands as a sudo-capable user, or omit `sudo` if already root. On Ubuntu/Debian images using socket activation, also check `systemctl status ssh.socket --no-pager`. Keep the provider console open while resolving problems so you do not lock yourself out.

## After SSH works

SSH access does not deploy PostLine or send mail. The next step is to verify the rebuilt host and install the **private sandbox**. A domain, Cloudflare token, and email credentials are not needed to establish SSH or run that sandbox.

**References:** [Microsoft: Key-based authentication in OpenSSH for Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement) · [OpenSSH: ssh-keygen](https://man.openbsd.org/ssh-keygen.1) · [OpenSSH: client configuration](https://man.openbsd.org/ssh_config.5)
