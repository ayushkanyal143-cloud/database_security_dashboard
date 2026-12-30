# Database Security Assessment Dashboard

**Database Server Exposure and Configuration Assessment**

Ethical Hacking and Penetration Testing  
B.Tech CSE (Cyber Security & Forensics), Semester V  
Group 10 · Faculty: Rahul Kumar

This is a classroom desktop prototype. It organises a controlled assessment of one faculty-approved lab database. It is not an exploitation tool.

The recorded lab is:

| Item | Value |
| --- | --- |
| Testing machine | Kali Linux, 192.168.227.130 |
| Target | Metasploitable 2, 192.168.227.128 |
| Database | MySQL on TCP/3306 |
| Recorded version | MySQL 5.0.51a-3ubuntu5 |
| Testing date | 22 November 2026 |
| Profile label | Approved Lab Demo Profile |

## Purpose

The dashboard shows how a junior team separates three kinds of information:

- **LIVE CHECK** — a result produced by a button in the current session
- **IMPORTED EVIDENCE** — the recorded 22 November 2026 lab notes
- **MANUAL OBSERVATION** — a note typed by the operator

A recorded result is never labelled as a live scan. Demo Mode can present the full workflow when the virtual machines are switched off.

## How to run

Python 3.10 or newer is required. Tkinter must be available (it is part of the standard installer on Windows).

```bash
python main.py
```

No pip install is required. The dashboard stores its own notes in local JSON files and does not use a cloud service, a web server, or a database of its own.

Optional developer check:

```bash
python main.py --self-test
```

## Demo Mode

Click **DEMO MODE** in the header.

The banner changes to:

`DEMO MODE  ·  RECORDED LAB EVIDENCE – NOT A CURRENT LIVE SCAN`

Demo Mode reloads the recorded profile, findings, and evidence. It does not open a socket and it does not pretend that a live scan just happened. Use it in class when the lab network is unavailable.

## Live Mode

Live checks stay locked until the operator ticks:

`I confirm this target is part of my authorised isolated lab.`

Editing a target field clears that confirmation. The only live actions are:

1. A TCP connect to port **3306** using `socket.connect_ex`
2. `nmap -sV -p 3306 <approved private address>`
3. `nmap -p 3306 --script mysql-info <approved private address>`

The command is built in code, shown before it runs, and executed only after a confirmation dialog. There is no command box. `shell=True` is not used. Public Internet addresses are rejected. The application does not log in to MySQL.

Nmap is optional. If it is missing, the status line says:

`Nmap was not found. The basic Python socket reachability check is still available.`

## Safety restrictions

The prototype will not:

- brute-force or guess passwords
- run destructive SQL (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`)
- execute exploits or raise privileges
- change the remote database configuration
- accept an arbitrary shell command
- run any check automatically at startup
- scan public Internet addresses

Reachable does not mean vulnerable. An empty password field is not treated as proof of a blank-password login. `bind-address = 0.0.0.0` is not described as automatic Internet exposure. `--skip-ssl` is shown only as a recorded legacy-lab note, and the screen says it is not a production recommendation.

The risk view is a fixed rule list for six recorded findings. It is not an AI model and it does not calculate CVSS. The “after” column is a recommended configuration. The program does not apply it.

## How evidence is stored

| File | Contents |
| --- | --- |
| `data/demo_profile.json` | Lab profile shown on Target & Scope |
| `data/findings.json` | The six recorded findings, remediation, and before/after lists |
| `data/evidence.json` | Accounts, grants, configuration, validation notes, and the evidence register |
| `data/activity_log.json` | Button-level activity for the local session |

Missing files are created on first run. A malformed JSON file is moved aside as `*.corrupt.bak` and replaced with the built-in recorded lab data so the demo can still open.

Evidence IDs E-01 to E-15 are the recorded set. New rows continue from the next free ID. A screenshot is stored as a path only. The image file is not modified.

## How reports are generated

Generate Report writes four files into `reports/`:

- `assessment_report_<timestamp>.txt`
- `assessment_report_<timestamp>.html`
- `findings_<timestamp>.csv`
- `evidence_<timestamp>.csv`

The report has 15 sections: project information, scope, target, methodology, service discovery, account review, privilege review, configuration review, safe validation, findings, risk prioritisation, remediation, limitations, evidence register, and team contribution. Live output appears only if a check was actually run.

## Architecture

`main.py` opens the window. `app.py` draws the pages and calls the modules. The modules do not import Tkinter, so the assessment rules can be explained without walking through widget code.

```text
database_security_dashboard/
├── main.py                 starts the window, or --self-test
├── app.py                  sidebar, pages, buttons, activity log
├── config.py               recorded lab values, colours, safety copy
├── requirements.txt        standard library only; Nmap is optional
├── README.md
├── modules/
│   ├── target.py           IPv4 checks and private-lab address rule
│   ├── service_check.py    TCP/3306 and the two approved Nmap commands
│   ├── evidence.py         JSON load/save and new evidence IDs
│   ├── analysis.py         account-note labels; does not add findings
│   ├── risk_engine.py      counts and orders the six recorded findings
│   └── report_generator.py TXT, HTML, and CSV reports
├── data/                   local JSON stores
├── reports/                generated reports
└── assets/                 optional screenshot notes
```

## What each module does

- **config.py** holds the Approved Lab Demo Profile, the six findings, the evidence seed, team names, and the allowed/prohibited lists.
- **target.py** checks that a live target is a valid private or loopback IPv4 address.
- **service_check.py** runs the socket check and refuses any Nmap command that is not one of the two approved argument lists.
- **evidence.py** reads and writes JSON and keeps the classroom demo alive if a file is corrupt.
- **analysis.py** explains wildcard hosts and empty password-field notes. It does not connect to MySQL.
- **risk_engine.py** sorts and counts findings. It does not invent a seventh finding.
- **report_generator.py** writes the local report from the data already on screen.

## Classroom sequence (5–7 minutes)

1. Open the prototype with `python main.py`.
2. If the VMs are offline, click **DEMO MODE** and read the recorded-evidence banner.
3. Open **Target & Scope** and show Metasploitable 2 at 192.168.227.128.
4. Tick the authorisation checkbox.
5. Open **Service Discovery** and run **Check TCP/3306 reachability**.
6. If Nmap is installed, run the approved service check. The command is shown first.
7. Show the recorded version `MySQL 5.0.51a-3ubuntu5` under the recorded-evidence panel.
8. Open **Account Audit** and show `root@%` and `guest@%`.
9. Open **Privilege Audit** and highlight `guest@%` with `ALL PRIVILEGES` and `GRANT OPTION`.
10. Open **Configuration Audit** and show `0.0.0.0:3306` and `bind-address = 0.0.0.0`.
11. Open **Safe Validation** and show `USER()`, `CURRENT_USER()`, and the read-only guestbook note.
12. Open **Risk Dashboard**: Critical 1, High 4, Medium 1.
13. Open **Remediation** and compare Before / Observed with After / Recommended.
14. Open **Generate Report**.

## Team

| Name | Roll number | Contribution |
| --- | --- | --- |
| Sambhav | 590013895 | Scope, lab setup, target identification and reconnaissance |
| Ayush Singh Kanyal | 590014626 | Database exposure testing, Nmap/MySQL service discovery and version analysis |
| Palak Sachdeva | 590012482 | Database users, authentication and privilege assessment |
| Aahna | 590014560 | Remote-access/configuration review and safe dummy-data validation |
| Hitesh Kumar Rathee | 590016748 | Risk analysis, remediation, evidence organisation and final documentation |

Technical findings in this project are the six recorded lab findings only. They must stay tied to evidence from the authorised training environment.
