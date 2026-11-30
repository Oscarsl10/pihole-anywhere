// Pi-hole DNS watchdog (compiled program, runs as SYSTEM from a scheduled task).
//
// Every 15 s it checks whether Pi-hole answers on 127.0.0.1 / ::1 (query "pi.hole"):
//  - answers    -> DNS of the active Wi-Fi/Ethernet adapters = 127.0.0.1 / ::1
//  - 2 failures -> restores the original DNS of each adapter (DHCP or whatever
//                  static servers it had), saved in dns-backup.json
// status.json keeps the PC's LAN IPs (written only when they change). Log: watchdog.log
//
// Build: build.ps1 (uses the .NET Framework csc.exe that ships with Windows).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

static class Watchdog
{
    const string PiV4 = "127.0.0.1";
    const string PiV6 = "::1";
    const int Interval = 15000;
    const int FailThreshold = 2;
    static readonly Regex VirtualRx = new Regex(
        "Hyper-V|Virtual|VMware|VirtualBox|Bluetooth|TAP-|WireGuard|Wintun|Loopback|WAN Miniport|Wi-Fi Direct",
        RegexOptions.IgnoreCase);

    static string dir, logFile, backupFile, statusFile;

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    static extern bool SetProcessWorkingSetSize(IntPtr proc, IntPtr min, IntPtr max);

    static readonly byte[] Query = BuildQuery();

    static byte[] BuildQuery()
    {
        var q = new List<byte> { 0x50, 0x48, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var label in new[] { "pi", "hole" })
        {
            q.Add((byte)label.Length);
            q.AddRange(Encoding.ASCII.GetBytes(label));
        }
        q.AddRange(new byte[] { 0, 0, 1, 0, 1 });
        return q.ToArray();
    }

    static void Main()
    {
        dir = Path.GetDirectoryName(Process.GetCurrentProcess().MainModule.FileName);
        logFile = Path.Combine(dir, "watchdog.log");
        backupFile = Path.Combine(dir, "dns-backup.json");
        statusFile = Path.Combine(dir, "status.json");

        // Single instance
        bool created;
        using (var m = new Mutex(true, "Global\\PiholeDnsWatchdog", out created))
        {
            if (!created) return;
            Log("Watchdog started (interval 15 s)");
            Run();
        }
    }

    static void Run()
    {
        int fails = 0;
        string state = null;      // "pihole" | "default"
        string lastStatus = "";

        while (true)
        {
            try
            {
                bool up = TestPihole();
                if (up)
                {
                    fails = 0;
                    if (state != "pihole") Log("Pi-hole is answering: using Pi-hole");
                    state = "pihole";
                    SetPiholeDns();   // idempotent: also covers adapters that connect later
                }
                else
                {
                    fails++;
                    if (fails >= FailThreshold && state != "default")
                    {
                        Log("Pi-hole is not answering (" + fails + " failures): falling back to the default DNS");
                        RestoreDefaultDns();
                        state = "default";
                    }
                }

                var ips = LanIps();
                string key = up + "|" + string.Join(",", ips.Select(x => x[0] + "=" + x[1]));
                if (key != lastStatus)
                {
                    WriteStatus(up, ips);
                    Log("Status: piholeUp=" + up + " LAN IPs: " + string.Join(", ", ips.Select(x => x[1])));
                    lastStatus = key;
                }
            }
            catch (Exception e)
            {
                Log("Error: " + e.Message);
            }
            // Release memory between cycles: the process sleeps most of the time
            GC.Collect();
            GC.WaitForPendingFinalizers();
            SetProcessWorkingSetSize(Process.GetCurrentProcess().Handle, (IntPtr)(-1), (IntPtr)(-1));
            Thread.Sleep(Interval);
        }
    }

    // ---------------- Pi-hole ----------------

    static bool TestPihole()
    {
        foreach (var s in new[] { PiV4, PiV6 })
        {
            try
            {
                var ip = IPAddress.Parse(s);
                using (var udp = new UdpClient(ip.AddressFamily))
                {
                    udp.Client.ReceiveTimeout = 1500;
                    udp.Send(Query, Query.Length, new IPEndPoint(ip, 53));
                    var remote = new IPEndPoint(ip, 0);
                    var r = udp.Receive(ref remote);
                    if (r.Length >= 12 && r[0] == 0x50 && r[1] == 0x48 && (r[3] & 0x0F) == 0 && (r[6] * 256 + r[7]) >= 1)
                        return true;
                }
            }
            catch { }
        }
        return false;
    }

    // ---------------- Adapters ----------------

    static bool IsLanType(NetworkInterfaceType t)
    {
        return t == NetworkInterfaceType.Ethernet || t == NetworkInterfaceType.Wireless80211 ||
               t == NetworkInterfaceType.GigabitEthernet || t == NetworkInterfaceType.FastEthernetT ||
               t == NetworkInterfaceType.FastEthernetFx;
    }

    static List<NetworkInterface> LanAdapters()
    {
        var list = new List<NetworkInterface>();
        foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (n.OperationalStatus != OperationalStatus.Up || !IsLanType(n.NetworkInterfaceType)) continue;
            if (VirtualRx.IsMatch(n.Description) || n.Name.Contains("vEthernet")) continue;
            bool gw = n.GetIPProperties().GatewayAddresses.Any(g =>
                g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any));
            if (gw) list.Add(n);
        }
        return list;
    }

    static bool PointsToPihole(NetworkInterface n)
    {
        var dns = n.GetIPProperties().DnsAddresses.Select(a => Regex.Replace(a.ToString(), "%\\d+$", "")).ToList();
        return dns.Count == 2 && dns.Contains(PiV4) && dns.Contains(PiV6);
    }

    static List<string[]> LanIps()
    {
        var res = new List<string[]>();
        foreach (var n in LanAdapters())
            foreach (var u in n.GetIPProperties().UnicastAddresses)
                if (u.Address.AddressFamily == AddressFamily.InterNetwork && !u.Address.ToString().StartsWith("169.254."))
                    res.Add(new[] { n.Name, u.Address.ToString(), u.PrefixLength.ToString() });
        return res;
    }

    static string[] RegList(string path)
    {
        using (var k = Registry.LocalMachine.OpenSubKey(path))
        {
            if (k == null) return new string[0];
            var v = k.GetValue("NameServer", "") as string ?? "";
            return v.Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries);
        }
    }

    // ---------------- DNS changes ----------------

    static void Netsh(string args)
    {
        var psi = new ProcessStartInfo("netsh.exe", args)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        using (var p = Process.Start(psi))
        {
            string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(15000);
            if (p.ExitCode != 0) Log("netsh " + args + " -> " + o.Trim());
        }
    }

    static void SetDnsList(string name, string family, string[] servers)
    {
        string n = "name=\"" + name + "\"";
        if (servers.Length == 0)
        {
            Netsh("interface " + family + " set dnsservers " + n + " source=dhcp");
            return;
        }
        Netsh("interface " + family + " set dnsservers " + n + " source=static address=" + servers[0] + " register=primary validate=no");
        for (int i = 1; i < servers.Length; i++)
            Netsh("interface " + family + " add dnsservers " + n + " address=" + servers[i] + " index=" + (i + 1) + " validate=no");
    }

    static void FlushDns()
    {
        var psi = new ProcessStartInfo("ipconfig.exe", "/flushdns") { UseShellExecute = false, CreateNoWindow = true };
        using (var p = Process.Start(psi)) p.WaitForExit(10000);
    }

    static void SetPiholeDns()
    {
        Dictionary<string, string[][]> backup = null;
        bool changed = false;
        foreach (var n in LanAdapters())
        {
            if (PointsToPihole(n)) continue;
            if (backup == null) backup = ReadBackup();
            if (!backup.ContainsKey(n.Id))
            {
                var v4 = RegList("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" + n.Id);
                var v6 = RegList("SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces\\" + n.Id);
                if (string.Join(",", v4) != PiV4)   // never save our own settings as the "original"
                {
                    backup[n.Id] = new[] { new[] { n.Name }, v4, v6 };
                    SaveBackup(backup);
                }
            }
            SetDnsList(n.Name, "ipv4", new[] { PiV4 });
            SetDnsList(n.Name, "ipv6", new[] { PiV6 });
            Log("DNS of '" + n.Name + "' -> Pi-hole (" + PiV4 + ", " + PiV6 + ")");
            changed = true;
        }
        if (changed) FlushDns();
    }

    static void RestoreDefaultDns()
    {
        var backup = ReadBackup();
        bool changed = false;
        foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!PointsToPihole(n)) continue;
            string[][] orig;
            var v4 = new string[0];
            var v6 = new string[0];
            if (backup.TryGetValue(n.Id, out orig)) { v4 = orig[1]; v6 = orig[2]; }
            SetDnsList(n.Name, "ipv4", v4);
            SetDnsList(n.Name, "ipv6", v6);
            var all = v4.Concat(v6).ToArray();
            Log("DNS of '" + n.Name + "' restored to " + (all.Length > 0 ? "static: " + string.Join(", ", all) : "DHCP (default)"));
            changed = true;
        }
        if (changed) FlushDns();
    }

    // ---------------- Files ----------------

    static void Log(string msg)
    {
        try
        {
            var fi = new FileInfo(logFile);
            if (fi.Exists && fi.Length > 1024 * 1024)
            {
                File.Copy(logFile, logFile + ".old", true);
                File.WriteAllText(logFile, "");
            }
            File.AppendAllText(logFile, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " " + msg + "\r\n");
        }
        catch { }
    }

    static string J(string s) { return "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\""; }
    static string JArr(IEnumerable<string> a) { return "[" + string.Join(",", a.Select(J)) + "]"; }

    // Format: { "{GUID}": { "name": "...", "v4": [...], "v6": [...] } }
    static Dictionary<string, string[][]> ReadBackup()
    {
        var d = new Dictionary<string, string[][]>();
        if (!File.Exists(backupFile)) return d;
        string txt = File.ReadAllText(backupFile);
        foreach (Match m in Regex.Matches(txt, "\"(\\{[0-9A-Fa-f-]+\\})\"\\s*:\\s*\\{(.*?)\\}", RegexOptions.Singleline))
        {
            string body = m.Groups[2].Value;
            d[m.Groups[1].Value] = new[] { new[] { Field(body, "name").FirstOrDefault() ?? "" }, Field(body, "v4"), Field(body, "v6") };
        }
        return d;
    }

    static string[] Field(string body, string name)
    {
        var m = Regex.Match(body, "\"" + name + "\"\\s*:\\s*(\\[[^\\]]*\\]|\"[^\"]*\"|null)");
        if (!m.Success) return new string[0];
        return Regex.Matches(m.Groups[1].Value, "\"([^\"]*)\"").Cast<Match>()
            .Select(x => x.Groups[1].Value).Where(x => x.Length > 0).ToArray();
    }

    static void SaveBackup(Dictionary<string, string[][]> d)
    {
        var parts = d.Select(kv => J(kv.Key) + ": { \"name\": " + J(kv.Value[0][0]) +
                                   ", \"v4\": " + JArr(kv.Value[1]) + ", \"v6\": " + JArr(kv.Value[2]) + " }");
        File.WriteAllText(backupFile, "{\r\n  " + string.Join(",\r\n  ", parts) + "\r\n}\r\n");
    }

    static void WriteStatus(bool up, List<string[]> ips)
    {
        var arr = ips.Select(x => "{ \"adapter\": " + J(x[0]) + ", \"ip\": " + J(x[1]) + ", \"prefix\": " + x[2] + " }");
        File.WriteAllText(statusFile,
            "{\r\n  \"updated\": " + J(DateTime.Now.ToString("s")) + ",\r\n  \"piholeUp\": " + (up ? "true" : "false") +
            ",\r\n  \"lanIps\": [" + string.Join(", ", arr) + "]\r\n}\r\n");
    }
}
