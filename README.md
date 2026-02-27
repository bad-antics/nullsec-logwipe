<!-- 
SEO Keywords: NullSec LogWipe, Scala log cleaner, anti-forensics, log manipulation,
evidence removal, syslog cleaner, audit trail, wtmp utmp lastlog, trace removal,
bad-antics, NullSec Framework, red team tools, log tampering
-->

<div align="center">

# 🧹 NullSec LogWipe

### Advanced Log Analysis & Manipulation

[![Discord](https://img.shields.io/badge/🔑_GET_KEYS-x.com/AnonAntics-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://x.com/AnonAntics)
[![GitHub](https://img.shields.io/badge/GitHub-bad--antics-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/bad-antics)
[![License](https://img.shields.io/badge/License-NLW--XXX-red?style=for-the-badge)](LICENSE)

[![Scala](https://img.shields.io/badge/Scala-DC322F?style=for-the-badge&logo=scala&logoColor=white)]()

```
    ███▄    █  █    ██  ██▓     ██▓      ██████ ▓█████  ▄████▄  
    ██ ▀█   █  ██  ▓██▒▓██▒    ▓██▒    ▒██    ▒ ▓█   ▀ ▒██▀ ▀█  
   ▓██  ▀█ ██▒▓██  ▒██░▒██░    ▒██░    ░ ▓██▄   ▒███   ▒▓█    ▄ 
   ▓██▒  ▐▌██▒▓▓█  ░██░▒██░    ▒██░      ▒   ██▒▒▓█  ▄ ▒▓▓▄ ▄██▒
   ▒██░   ▓██░▒▒█████▓ ░██████▒░██████▒▒██████▒▒░▒████▒▒ ▓███▀ ░
   ░ ▒░   ▒ ▒ ░▒▓▒ ▒ ▒ ░ ▒░▓  ░░ ▒░▓  ░▒ ▒▓▒ ▒ ░░░ ▒░ ░░ ░▒ ▒  ░
   ▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄
   █░░░░░░░░░░░░░░░░ L O G W I P E ░░░░░░░░░░░░░░░░░░░░░░░░░░░█
   ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
                       bad-antics
```

### 🔓 **[Join x.com/AnonAntics](https://x.com/AnonAntics)** for premium features!

</div>

---

## 🎯 Features

- 📋 **Log Analysis** - Parse and analyze system logs
- 🔍 **Pattern Search** - Find entries by IP, user, command
- 🧹 **Selective Removal** - Remove specific log entries
- 📅 **Time-based Filtering** - Filter by date ranges
- 🔒 **Binary Logs** - Handle wtmp, utmp, lastlog, btmp
- 📊 **Statistics** - Log activity analysis

### Supported Log Types
- `/var/log/auth.log`, `/var/log/secure`
- `/var/log/syslog`, `/var/log/messages`
- `/var/log/wtmp`, `/var/log/utmp`, `/var/log/lastlog`
- `/var/log/btmp` (failed logins)
- Apache/Nginx access & error logs
- Custom log formats

---

## 🚀 Usage

```bash
# Analyze log file
scala logwipe.scala analyze -f /var/log/auth.log

# Search for IP
scala logwipe.scala search -f /var/log/syslog -p "192.168.1.100"

# Remove entries (requires root)
scala logwipe.scala wipe -f /var/log/auth.log --ip 10.0.0.50

# Clear binary logs
scala logwipe.scala wipe-bin --user attacker
```

---

<div align="center">

**[Discord](https://x.com/AnonAntics)** • **[GitHub](https://github.com/bad-antics)**

*Made with 💀 by bad-antics*

</div>
