
import platform
import os
import socket
import shutil
import subprocess
import json
import getpass
import time

try:
    import psutil
except ImportError:
    psutil = None


# ---------- HELPER FUNCTIONS ----------

def heading(title):
    print("\n" + "=" * 50)
    print(f"  {title}")
    print("=" * 50)


def pause():
    input("\nPress Enter to return to the menu...")


def run_command(command):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=10
        )
        return result.stdout.strip(), result.returncode
    except (OSError, subprocess.TimeoutExpired):
        return "", 1


# ---------- OPTION 1: SYSTEM INFORMATION ----------

def system_information():
    heading("SYSTEM INFORMATION")

    print("Operating System :", platform.system())
    print("OS Version       :", platform.version())
    print("Machine          :", platform.machine())
    print("Processor        :", platform.processor() or "Not available")
    print("Hostname         :", socket.gethostname())
    print("Current User     :", getpass.getuser())
    print("Python Version   :", platform.python_version())

    pause()


# ---------- OPTION 2: CPU AND RAM ----------

def cpu_ram_monitor():
    heading("CPU & RAM MONITORING")

    if psutil is None:
        print("Install psutil to enable this feature:")
        print("python -m pip install psutil")
        pause()
        return

    print(f"CPU Usage: {psutil.cpu_percent(interval=1)}%")

    memory = psutil.virtual_memory()
    print(f"Total RAM: {memory.total / (1024**3):.2f} GB")
    print(f"Used RAM : {memory.used / (1024**3):.2f} GB")
    print(f"Free RAM : {memory.available / (1024**3):.2f} GB")
    print(f"RAM Usage: {memory.percent}%")

    pause()


# ---------- OPTION 3: DISK STORAGE ----------

def disk_monitor():
    heading("DISK STORAGE MONITORING")

    if platform.system() == "Windows":
        drives = [
            f"{letter}:\\"
            for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            if os.path.exists(f"{letter}:\\")
        ]
    else:
        drives = ["/"]

    for drive in drives:
        try:
            usage = shutil.disk_usage(drive)
            total = usage.total / (1024**3)
            used = usage.used / (1024**3)
            free = usage.free / (1024**3)

            print(f"\nDrive: {drive}")
            print(f"Total: {total:.2f} GB")
            print(f"Used : {used:.2f} GB")
            print(f"Free : {free:.2f} GB")
            print(f"Usage: {used / total * 100:.1f}%")

        except OSError:
            print(f"Could not access {drive}")

    pause()


# ---------- OPTION 4: NETWORK INFORMATION ----------

def network_information():
    heading("NETWORK INFORMATION")

    hostname = socket.gethostname()
    print("Hostname:", hostname)

    try:
        ip_address = socket.gethostbyname(hostname)
        print("Local IP:", ip_address)
    except socket.gaierror:
        print("Local IP: Unable to determine")

    if psutil is not None:
        print("\nNetwork Interfaces:")

        for interface, addresses in psutil.net_if_addrs().items():
            print(f"\n{interface}")

            for address in addresses:
                if address.family == socket.AF_INET:
                    print("  IPv4:", address.address)
                elif address.family == socket.AF_INET6:
                    print("  IPv6:", address.address)

        print("\nNetwork Traffic:")

        stats = psutil.net_io_counters()
        print(f"Bytes Sent: {stats.bytes_sent / (1024**2):.2f} MB")
        print(f"Bytes Received: {stats.bytes_recv / (1024**2):.2f} MB")
    else:
        print("Install psutil for detailed network information.")

    pause()


# ---------- OPTION 5: RUNNING PROCESSES ----------

def running_processes():
    heading("RUNNING PROCESSES")

    if psutil is None:
        print("Install psutil to enable process monitoring:")
        print("python -m pip install psutil")
        pause()
        return

    print(f"{'PID':<10} {'NAME':<30} {'STATUS':<15}")
    print("-" * 55)

    count = 0

    try:
        for process in psutil.process_iter(
            ["pid", "name", "status"]
        ):
            try:
                info = process.info
                print(
                    f"{info['pid']:<10} "
                    f"{(info['name'] or 'Unknown')[:29]:<30} "
                    f"{info['status'] or 'Unknown':<15}"
                )
                count += 1

                if count >= 30:
                    print("\nShowing first 30 processes.")
                    break

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    except Exception as error:
        print("Could not retrieve processes:", error)

    pause()


# ---------- OPTION 6A: WINDOWS SECURITY AUDIT ----------

def windows_security_audit():
    heading("WINDOWS SECURITY AUDIT")

    checks = {
        "Windows Firewall": """
            Get-NetFirewallProfile |
            Select-Object Name, Enabled |
            ConvertTo-Json -Compress
        """,

        "Windows Defender": """
            Get-MpComputerStatus |
            Select-Object AntivirusEnabled,
            RealTimeProtectionEnabled |
            ConvertTo-Json -Compress
        """,

        "Windows Update Service": """
            Get-Service -Name wuauserv |
            Select-Object Name, Status |
            ConvertTo-Json -Compress
        """,

        "Administrator Privileges": """
            $p = New-Object Security.Principal.WindowsPrincipal(
              [Security.Principal.WindowsIdentity]::GetCurrent()
            )
            @{
              IsAdministrator = $p.IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator
              )
            } | ConvertTo-Json -Compress
        """,

        "Guest Account": """
            Get-LocalUser -Name Guest -ErrorAction Stop |
            Select-Object Name, Enabled |
            ConvertTo-Json -Compress
        """
    }

    for name, command in checks.items():
        print(f"\n[CHECK] {name}")

        try:
            result = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    command
                ],
                capture_output=True,
                text=True,
                timeout=15
            )

            if result.returncode != 0 or not result.stdout.strip():
                print("[UNAVAILABLE] Could not complete this check.")
                continue

            data = json.loads(result.stdout.strip())

            if isinstance(data, dict):
                data = [data]

            for item in data:
                for key, value in item.items():
                    print(f"{key}: {value}")

                    if key == "Enabled" and value is False:
                        print("[WARNING] Review this setting.")

                    if key in (
                        "AntivirusEnabled",
                        "RealTimeProtectionEnabled"
                    ) and value is False:
                        print("[WARNING] Review Defender protection.")

        except (OSError, subprocess.TimeoutExpired,
                json.JSONDecodeError) as error:
            print("[UNAVAILABLE]", error)

    print("\nWindows audit completed.")
    print("This audit reads settings; it does not change them.")


# ---------- OPTION 6B: LINUX SECURITY AUDIT ----------

def linux_security_audit():
    heading("LINUX SECURITY AUDIT")

    # 1. Current privileges
    print("\n[CHECK] Current User")
    print("Username:", getpass.getuser())

    if hasattr(os, "geteuid"):
        print("Root privileges:", os.geteuid() == 0)

    # 2. Firewall status
    print("\n[CHECK] Firewall Status")

    ufw_output, ufw_code = run_command(["ufw", "status"])

    if ufw_code == 0 and ufw_output:
        print(ufw_output)
    else:
        nft_output, nft_code = run_command(["nft", "list", "ruleset"])

        if nft_code == 0 and nft_output:
            print("nftables ruleset is available.")
            print(nft_output[:1500])
        else:
            print("Firewall status unavailable.")
            print("UFW/nftables may be missing or need elevated privileges.")

    # 3. SSH service status
    print("\n[CHECK] SSH Service")

    if shutil.which("systemctl"):
        output, code = run_command(
            ["systemctl", "is-active", "ssh"]
        )

        if code != 0:
            output, code = run_command(
                ["systemctl", "is-active", "sshd"]
            )

        print("SSH status:", output or "Inactive or unavailable")
    else:
        print("systemctl is not available.")

    # 4. Listening TCP ports
    print("\n[CHECK] Listening TCP Ports")

    if psutil is not None:
        try:
            found = False

            for connection in psutil.net_connections(kind="tcp"):
                if connection.status == "LISTEN":
                    found = True
                    local = connection.laddr
                    print(
                        f"Port: {local.port}, "
                        f"Address: {local.ip}"
                    )

            if not found:
                print("No listening TCP ports found or accessible.")

        except (psutil.AccessDenied, OSError):
            print("Permission denied. Try running with sudo.")
    else:
        print("Install psutil to check listening ports.")

    # 5. Available package updates
    print("\n[CHECK] Available Package Updates")

    if shutil.which("apt"):
        print("Run 'sudo apt update' to refresh package information.")
        print("This audit does not install or update packages.")
    else:
        print("APT is unavailable; this check is for Debian-based Linux.")

    print("\nLinux audit completed.")
    print("Review findings manually; this is not a full security scan.")


# ---------- OPTION 6: CROSS-PLATFORM SECURITY AUDIT ----------

def security_audit():
    current_os = platform.system()

    if current_os == "Windows":
        windows_security_audit()
    elif current_os == "Linux":
        linux_security_audit()
    else:
        heading("SECURITY AUDIT")
        print(f"Unsupported operating system: {current_os}")

    pause()


# ---------- MAIN MENU: OPTIONS 1 TO 7 ----------

def main():
    while True:
        heading("KALI SYSTEM EXPLORER")

        print("1. System Information")
        print("2. CPU & RAM Monitoring")
        print("3. Disk Storage Monitoring")
        print("4. Network Information")
        print("5. Running Processes")
        print("6. Security Audit")
        print("7. Exit")

        choice = input("\nSelect an option (1-7): ").strip()

        if choice == "1":
            system_information()

        elif choice == "2":
            cpu_ram_monitor()

        elif choice == "3":
            disk_monitor()

        elif choice == "4":
            network_information()

        elif choice == "5":
            running_processes()

        elif choice == "6":
            security_audit()

        elif choice == "7":
            print("\nExiting System Explorer. Goodbye!")
            break

        else:
            print("Invalid choice. Please select 1 to 7.")
            time.sleep(1)


if __name__ == "__main__":
    main()
