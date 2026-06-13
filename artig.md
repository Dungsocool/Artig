# Artig

# I. USER FLAG

After identifying the target IP, I proceeded to scan all TCP ports using `nmap` to see what services were open on the machine.

![image.png](image.png)

The results show that the target has 4 main ports open:

- `21/tcp`: FTP, allows anonymous login and contains the `note.txt` file
- `22/tcp`: SSH
- `80/tcp`: HTTP, running Apache and WordPress
- `6379/tcp`: Redis

At this step, I will **not focus on SSH yet** because this service usually requires valid **username/password** credentials. Instead, I prioritize checking services where information can be gathered first, specifically FTP because of anonymous login, HTTP because WordPress is running, and Redis because this port is exposed to the outside.

`Port 21` is the FTP service. In the nmap results, **FTP allows anonymous login**, meaning I can log in without real credentials. Therefore, I checked FTP first to see if any files were exposed.

![image.png](image%201.png)

After logging in anonymously, I saw a file named `note.txt` and downloaded it to read. The file content indicated that the system is using a plugin named `site editor` and mentioned `user Max`. This is a hint to switch to WordPress enumeration on `port 80`.

![image.png](image%202.png)

When accessing `port 80`, I saw that this is a default WordPress site. At this point, the first direction I thought of was testing the `wp-login` page to see if I could log in as admin. However, at this time, I **only had a hint about user Max from the note.txt file, with no clear password yet.**

Therefore, I did not brute force login immediately but prioritized `WordPress enumeration` first to **find more information such as users, plugins, themes, or known vulnerabilities**. Especially since `note.txt` mentioned the site editor plugin, I used **aggressive plugins-detection** mode for WPScan to check the plugin more thoroughly.

I ran WPScan:

```basic
wpscan --url http://192.168.3.121 --api-token TOKEN --enumerate vp,vt,tt,cb,dbe,u --plugins-detection aggressive --force --random-user-agent
```

![image.png](image%203.png)

After running WPScan with the API token, the results detected the **site-editor plugin** at the path **wp-content/plugins/site-editor**. WPScan also identified the **plugin version as 1.1** and warned that this plugin is vulnerable to **Local File Inclusion CVE-2018-7422**.
At this point, I had a solid basis to move from enumeration to exploitation. Since the vulnerability is **LFI**, I tried to read the `/etc/passwd` file to confirm whether the server includes local files based on my input. This file is commonly used to test **LFI** because it **exists on almost all Linux systems and does not require root privileges to read.**

![image.png](image%204.png)

I looked up **CVE-2018-7422** and found that the vulnerability lies in the `ajax_shortcode_pattern.php` file, via the `ajax_path` parameter. According to the description, this parameter can be exploited to read local files on the server.
To test this, I passed `/etc/passwd` into `ajax_path`. This file is commonly used to test LFI on Linux because it exists by default and is usually readable. The result returned the contents of `/etc/passwd,` which **includes local users** like **max** and **mario**. 

![image.png](image%205.png)

Thus, LFI was successful.

After confirming LFI with `/etc/passwd`, I didn't stop at just reading that file. The next goal was to find configuration files that might contain **credentials or hints**. From the nmap results, I knew the target had Redis open on `port 6379`. In addition, `note.txt` also mentioned **core services and conf files**, so I prioritized reading the Redis configuration file.
I used LFI again and changed the value of `ajax_path` to `/etc/redis/redis.conf` to check the Redis configuration.

![image.png](image%206.png)

The `redis.conf` file is quite long, so I did not read the entire file manually but focused on searching for keywords related to password or user. In this file, there was a notable comment: **Max reminding Mario that the Redis password was too weak and needed to be changed**. Right below was the **configuration requirepass washington**, indicating that the Redis password is washington.
From here, I verified by logging into Redis with the password I just found. Since the comment directly mentioned Mario, I **continued to try reusing the password washington for user mario on FTP**.

![image.png](image%207.png)

I logged in successfully. When I saw the **.ssh** directory, I checked it and downloaded `id_rsa` to try SSH. However, this key required a passphrase so it couldn't be used immediately. I could try to crack the passphrase using john, but at this point, there was another more notable file, which was `.bash_history`. This file could tell me what commands user mario had run and what paths they had accessed. Therefore, I went back to FTP to download `.bash_history` to read first, instead of wasting time on the SSH key.

After downloading `.bash_history`, I saw that **mario had created an SSH key** and checked sudo. However, the key required a passphrase, so it couldn't be used immediately. A more notable point was that the history contained commands navigating to `/var/www/html`. This is the web root directory of WordPress, which usually contains configuration files like `wp-config.php` or configuration backup files.
Therefore, I returned to FTP with user mario and accessed `/var/www/html` to check if any sensitive files were left behind.

![image.png](image%208.png)

![image.png](image%209.png)

After entering the correct `/var/www/html` on FTP, I saw that this was a WordPress directory because there were files like `wp-login.php, wp-admin, wp-content and wp-config.php`. A notable point was the presence of the fil`e wp-config.php.bak`. This is a configuration backup file left forgotten in the web root. V`ì wp-config.php` usually contains database connection information, **mình tải file backup này về để kiểm tra credential**.

![image.png](image%2010.png)

In the `wp-config.php.bak` file, I found the database connection information for WordPress, including **DB_USER** as `wpmaxadmin` and **DB_PASSWORD** as `m92f21W86rrq`. Functionally, this is the password for WordPress to connect to the local database, so it couldn't be immediately concluded as the SSH password. Since note.txt previously mentioned that Max is a sysadmin and SSH is only for admin accounts, I tried using this password to SSH into user max.

![image.png](image%2011.png)

Login was successful, and I retrieved the user flag.

Flag: `HVM{XxWh4t-D1d-Y0u-Do-Max!!!xX}`

![image.png](image%2012.png)

# II. ROOT FLAG

![image.png](image%2013.png)

The result of **sudo -l** shows that max can run `/bin/bash` with **www-data** privileges without a password. This is not escalating straight to root, but it is highly valuable because **www-data** is the user running the web server and usually has write permissions in the web root. Therefore, I switched to **www-data** to check write permissions in `/var/www/html` and search for scripts or cron jobs related to backing up the website.

![image.png](image%2014.png)

After switching to **www-data**, I checked write permissions in the web root directory `/var/www/html`. I tried creating a file named `test.txt` and saw that the file was created successfully with owner **www-data**. This confirmed that the user **www-data** has write permissions in the web directory.
=> I thought of privilege escalation through scripts processing the web root. If there is a backup or maintenance script running with higher privileges and processing files in `/var/www/html`, I could exploit the write permissions of **www-data** to influence that script. Since custom scripts written by the admin are usually placed in `/opt`, I checked the `/opt` directory to see if there were any notable files.

![image.png](image%2015.png)

This script runs `tar` with wildcard `*` in `/var/www/html`. This is a sign of **Tar Wildcard Injection** - a technique that exploits shell expansion of `*` into a list of files, causing `tar` to mistake filenames for its own options.

![image.png](image%2016.png)

According to **GTFOBins**, `tar` supports the `--checkpoint-action=exec=<cmd>` option to execute commands at each checkpoint during processing. If we create files named `--checkpoint=1` and `--checkpoint-action=exec=<command>` in the target directory, when `tar *` expands, it will pass those filenames as actual options.

I needed to confirm whether this script is run automatically by root, checking the crontab:

```
cat /etc/crontab
```

![image.png](image%2017.png)

Confirmed that `backup.sh` is run by root every minute via cron. Now I will perform the exploitation.

**Step 1:** Switch to `www-data` (having privileges from `sudo -l`):

```
sudo -u www-data /bin/bash
```

**Step 2:** Create the payload in `/var/www/html`. I chose to set the SUID bit on bash — when cron runs `backup.sh` with root privileges, the command `chmod u+s /bin/bash` will be executed:

```
cd /var/www/html
# Create payload script
echo 'chmod u+s /bin/bash' > shell.sh
chmod +x shell.sh
# Create 2 files named after tar options
echo "" > "--checkpoint=1"
echo "" > "--checkpoint-action=exec=sh shell.sh"
```

**Step 3:** Wait for the cron to run (maximum 1 minute). Then check the SUID bit on `/bin/bash`:

```
ls -la /bin/bash
```

I saw `-rwsr-xr-x` (containing the `s` bit), exploitation successful. Exit to user `max` and invoke:

```
/bin/bash -p
```

The `-p` flag preserves the **effective UID = root** instead of dropping to a normal user.

![image.png](image%2018.png)

Flag: `HVM{xXw1lDc4rd-f0r-7h3-w1nNXx}`

![image.png](image%2019.png)

# **III. SUMMARY OF EXPLOITATION ATTACK FLOW**

## **Phase 1: Journey to Control the Normal User**

- **Initial Reconnaissance & Target Identification:**
    - Started by scanning all TCP ports on the target machine. Identified 4 notable services: FTP, SSH, HTTP, and Redis. Since SSH usually requires valid credentials, it was temporarily put aside to prioritize services that could gather information immediately: FTP because it allows anonymous login, HTTP because WordPress is running, and Redis because the port is exposed to the outside.
- **Gathering Information from FTP:**
    - Logged into FTP using anonymous and found an internal note file. This file revealed two important hints: the system is using a specific WordPress plugin and mentioned a sysadmin user. This was the starting point to switch to web enumeration.
- **WordPress Enumeration & Vulnerability Discovery:**
    - Based on the hint from the note file, conducted a WordPress scan with aggressive plugin detection. The result revealed a plugin with a known Local File Inclusion (LFI) vulnerability. The vulnerability allows reading arbitrary files on the server via a parameter that does not validate input.
- **LFI Exploitation & Expanded Information Gathering:**
    - Confirmed successful LFI by reading the system user list file, identifying local users on the machine. Not stopping there — knowing Redis is open and the note mentioned service configuration files, continued to use LFI to read the Redis configuration file. In the configuration file, discovered an internal comment mentioning a weak password, along with the actual Redis password.
- **Credential Reuse & Access Escalation:**
    - Tried reusing the Redis password for FTP with the known user — logged in successfully. From FTP, checked the user's command history and found they had accessed the web root directory. Navigated to that directory via FTP and found a forgotten WordPress configuration backup file containing database connection information, including the password.
- **Compromising the User:**
    - Since the initial note indicated SSH is only for admin accounts, tried using the database password found to SSH into the admin user. Logged in successfully and retrieved the User Flag.

---

## **Phase 2: Journey to Escalate Privileges to Root**

- **Privilege Review & Identifying Escalation Path:**
    - Right after obtaining the normal user shell, checked sudo privileges. Found that the current user can run a shell under www-data privileges without a password. This is not escalating directly to root, but www-data is the user running the web server — typically having write permissions to the web root directory.
- **Mechanism Research & Finding Logic Flaws:**
    - After switching to www-data, confirmed write permissions to the web directory. Simultaneously, checked scripts in system directories and found a backup script owned by root. This script compresses the entire web directory using tar with a wildcard. Checked the crontab to confirm the script is run automatically by root every minute.
- **Exploiting Configuration Design Flaw:**
    - This is a dangerous logic flaw: the script uses a wildcard in a directory that a low-privileged user can write to. When the shell expands the wildcard, files with names matching option flags of the compression tool will be mistaken for actual option flags. Leveraging this mechanism, created special files in the web directory so that when the compression tool runs under root, it automatically assigns a special attribute (SUID) to the system's command line interpreter.
- **Gaining Ultimate Control:**
    - After the cron triggered successfully, the command line interpreter was assigned the SUID bit. Just invoked the interpreter with the flag to preserve privileges to obtain the highest administrative shell, officially completing the takeover of the server.
