#![windows_subsystem = "windows"]
// LAN Discovery (Rust) — обнаружение устройств в локальной сети.
// Веб-интерфейс: http://localhost:5017
// Закрыли вкладку — процесс сам завершается через ~15 секунд (heartbeat).
// Только стандартная библиотека; ping/arp вызываются как процессы.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const PORT: u16 = 5017;
static LAST_BEAT: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn touch() { LAST_BEAT.store(now_secs(), Ordering::SeqCst); }

#[derive(Clone)]
struct Device {
    ip: String,
    host: String,
    mac: String,
    vendor: String,
    ms: u32,
}

#[derive(Default)]
struct Job {
    running: bool,
    progress: usize,
    total: usize,
    devices: Vec<Device>,
    log: Vec<String>,
    error: String,
}

fn run_hidden(program: &str, args: &[&str]) -> String {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    match cmd.output() {
        Ok(o) => {
            // cp866 -> utf8: грубая конвертация через OEM
            let bytes = [o.stdout, o.stderr].concat();
            decode_cp866(&bytes)
        }
        Err(_) => String::new(),
    }
}

fn decode_cp866(bytes: &[u8]) -> String {
    // минимальная таблица: ASCII оставляем, кириллицу CP866 -> Unicode
    let mut out = String::new();
    for &b in bytes {
        let c = match b {
            0x00..=0x7F => b as char,
            0x80..=0xAF => char::from_u32(0x0410 + (b as u32 - 0x80)).unwrap_or('?'), // А-Я а-п
            0xB0..=0xDF => match b {
                0xB0..=0xDF => '░', // псевдографика — не важна
                _ => '?',
            },
            0xE0..=0xEF => char::from_u32(0x0440 + (b as u32 - 0xE0)).unwrap_or('?'), // р-я
            0xF0 => 'Ё', 0xF1 => 'ё',
            _ => '?',
        };
        out.push(c);
    }
    out
}

fn my_network() -> String {
    // адрес локального интерфейса через UDP-«подключение»
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip().to_string();
                let p: Vec<&str> = ip.split('.').collect();
                if p.len() == 4 {
                    return format!("{}.{}.{}.0/24", p[0], p[1], p[2]);
                }
            }
        }
    }
    "192.168.1.0/24".into()
}

fn ping_ms(ip: &str) -> Option<u32> {
    let out = run_hidden("ping", &["-n", "1", "-w", "400", ip]);
    parse_ms(&out)
}

fn parse_ms(out: &str) -> Option<u32> {
    // "время<1мс" / "time=12ms" / "время=3мс"
    let lower = out.to_lowercase();
    for marker in ["время", "time"] {
        if let Some(pos) = lower.find(marker) {
            let rest = &lower[pos..];
            let digits: String = rest.chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !digits.is_empty() {
                return digits.parse().ok().map(|v: u32| v.max(1));
            }
        }
    }
    None
}

fn ping_name(ip: &str) -> (Option<u32>, String) {
    // ping -a резолвит имя: "Обмен пакетами с HOST [1.2.3.4]"
    let out = run_hidden("ping", &["-a", "-n", "1", "-w", "400", ip]);
    let mut name = String::new();
    if let Some(pos) = out.find('[') {
        let head = &out[..pos];
        // последнее слово перед '['
        if let Some(w) = head.split_whitespace().last() {
            let w = w.trim();
            if !w.is_empty() && w != ip && !w.contains("Pinging") && !w.contains("Обмен") {
                name = w.to_string();
            }
        }
    }
    (parse_ms(&out), name)
}

fn arp_table() -> HashMap<String, String> {
    let out = run_hidden("arp", &["-a"]);
    let mut table = HashMap::new();
    let bytes = out.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // ищем IP: цифры.цифры.цифры.цифры
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') { i += 1; }
            let token = &out[start..i];
            if token.matches('.').count() == 3 && token.parse::<std::net::Ipv4Addr>().is_ok() {
                // дальше в строке ищем MAC вида xx-xx-xx-xx-xx-xx
                let line_end = out[i..].find('\n').map(|p| i + p).unwrap_or(bytes.len());
                let line = &out[i..line_end];
                if let Some(mac) = find_mac(line) {
                    table.insert(token.to_string(), mac);
                }
                i = line_end;
            }
        } else {
            i += 1;
        }
    }
    table
}

fn find_mac(s: &str) -> Option<String> {
    let b = s.as_bytes();
    for i in 0..b.len().saturating_sub(16) {
        let seg = &s[i..i + 17];
        let parts: Vec<&str> = seg.split('-').collect();
        if parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit())) {
            return Some(seg.to_uppercase().replace('-', ""));
        }
    }
    None
}

fn vendor_of(mac: &str) -> &'static str {
    if mac.len() < 6 { return ""; }
    match &mac[..6] {
        "001A2B" | "3C5A37" | "F80F41" => "Cisco",
        "B827EB" | "DCA632" | "E45F01" => "Raspberry Pi",
        "18C086" | "50C7BF" | "C025E9" => "TP-Link",
        "1C5F2B" | "785476" => "D-Link",
        "00E04C" => "Realtek",
        "525400" => "QEMU/KVM",
        "080027" => "VirtualBox",
        "005056" | "000C29" => "VMware",
        "00155D" => "Hyper-V",
        "F4F5D8" | "A47733" => "Google",
        "3C22FB" | "A4B197" | "F0B479" => "Apple",
        "AC87A3" | "E8508B" | "4889E7" => "Samsung",
        "F81A67" | "58B035" => "Xiaomi",
        "04D38A" | "AC853D" => "Huawei",
        "94E70B" | "4C5E0C" | "74DAC1" => "MikroTik",
        "DC9FDB" | "788A20" | "E063DA" => "Ubiquiti",
        _ => "",
    }
}

fn run_scan(job: Arc<Mutex<Job>>, cidr: String) {
    {
        let mut j = job.lock().unwrap();
        j.running = true;
        j.devices.clear();
        j.log.clear();
        j.error.clear();
        j.progress = 0;
    }
    let hosts = match parse_cidr(&cidr) {
        Ok(h) => h,
        Err(e) => {
            let mut j = job.lock().unwrap();
            j.error = e;
            j.running = false;
            return;
        }
    };
    let total = hosts.len();
    {
        let mut j = job.lock().unwrap();
        j.total = total;
        j.log.push(format!("Сканирую {} — {} адресов...", cidr, total));
    }
    let alive: Arc<Mutex<Vec<(String, u32)>>> = Arc::new(Mutex::new(Vec::new()));
    let done = Arc::new(AtomicUsize::new(0));
    let tasks = Arc::new(Mutex::new(hosts.clone()));
    let mut handles = Vec::new();
    for _ in 0..100.min(total.max(1)) {
        let tasks = Arc::clone(&tasks);
        let alive = Arc::clone(&alive);
        let done = Arc::clone(&done);
        let job = Arc::clone(&job);
        handles.push(thread::spawn(move || loop {
            let ip = match tasks.lock().unwrap().pop() { Some(t) => t, None => break };
            if let Some(ms) = ping_ms(&ip) {
                alive.lock().unwrap().push((ip, ms));
            }
            let d = done.fetch_add(1, Ordering::SeqCst) + 1;
            if d % 8 == 0 || d == total {
                job.lock().unwrap().progress = d * 100 / total;
            }
        }));
    }
    for h in handles { let _ = h.join(); }

    {
        let mut j = job.lock().unwrap();
        let n = alive.lock().unwrap().len();
        j.log.push(format!("Откликнулось устройств: {}. Читаю ARP и имена...", n));
    }
    let macs = arp_table();
    let mut devices: Vec<Device> = {
        let alive = alive.lock().unwrap();
        alive.iter().map(|(ip, ms)| {
            let (_, name) = ping_name(ip);
            let mac = macs.get(ip).cloned().unwrap_or_default();
            Device {
                ip: ip.clone(),
                host: name,
                vendor: vendor_of(&mac).to_string(),
                mac,
                ms: *ms,
            }
        }).collect()
    };
    devices.sort_by_key(|d| {
        d.ip.split('.').map(|p| p.parse::<u32>().unwrap_or(0)).collect::<Vec<u32>>()
    });
    let mut j = job.lock().unwrap();
    j.log.push(format!("Готово: найдено {} устройств", devices.len()));
    j.devices = devices;
    j.progress = 100;
    j.running = false;
}

fn parse_cidr(cidr: &str) -> Result<Vec<String>, String> {
    let (base, bits) = cidr.trim().split_once('/').ok_or("Нужен формат CIDR, например 192.168.1.0/24")?;
    let bits: u32 = bits.parse().map_err(|_| "Некорректная маска".to_string())?;
    if bits < 22 || bits > 32 { return Err("Подсеть максимум /22 (1024 хоста)".into()); }
    let ip: std::net::Ipv4Addr = base.trim().parse().map_err(|_| "Некорректный IP".to_string())?;
    let base_u = u32::from(ip) & (!0u32 << (32 - bits));
    let count = 1u32 << (32 - bits);
    let mut out = Vec::new();
    for i in 1..count.saturating_sub(1).max(1) {
        out.push(std::net::Ipv4Addr::from(base_u + i).to_string());
    }
    Ok(out)
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn status_json(j: &Job) -> String {
    let devs: Vec<String> = j.devices.iter().map(|d| format!(
        "{{\"ip\":\"{}\",\"host\":\"{}\",\"mac\":\"{}\",\"vendor\":\"{}\",\"ms\":{}}}",
        d.ip, esc(&d.host), d.mac, d.vendor, d.ms)).collect();
    let logs: Vec<String> = j.log.iter().map(|l| format!("\"{}\"", esc(l))).collect();
    format!("{{\"running\":{},\"progress\":{},\"total\":{},\"devices\":[{}],\"log\":[{}],\"error\":\"{}\"}}",
            j.running, j.progress, j.total, devs.join(","), logs.join(","), esc(&j.error))
}

fn read_request(stream: &mut TcpStream) -> (String, String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut headers_end = None;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if headers_end.is_none() {
                    if let Some(pos) = find_sub(&buf, b"\r\n\r\n") { headers_end = Some(pos); }
                }
                if let Some(pos) = headers_end {
                    let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                    let clen: usize = head.lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse().ok()))
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + clen {
                        let line = head.lines().next().unwrap_or("").to_string();
                        let mut parts = line.split_whitespace();
                        return (parts.next().unwrap_or("").to_string(),
                                parts.next().unwrap_or("/").to_string(),
                                buf[pos + 4..pos + 4 + clen].to_vec());
                    }
                }
            }
            Err(_) => break,
        }
    }
    (String::new(), String::new(), Vec::new())
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn send(stream: &mut TcpStream, ctype: &str, body: &[u8]) {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\r\n",
                       ctype, body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

fn json_get(body: &[u8], key: &str) -> String {
    let s = String::from_utf8_lossy(body);
    let pat = format!("\"{}\":\"", key);
    if let Some(pos) = s.find(&pat) {
        let rest = &s[pos + pat.len()..];
        if let Some(end) = rest.find('"') { return rest[..end].to_string(); }
    }
    String::new()
}

const HTML: &str = include_str!("index.html");

fn main() {
    touch();
    #[cfg(windows)]
    unsafe {
        extern "system" {
            fn GetConsoleWindow() -> *mut core::ffi::c_void;
            fn ShowWindow(hwnd: *mut core::ffi::c_void, cmd: i32) -> i32;
        }
        let w = GetConsoleWindow();
        if !w.is_null() { ShowWindow(w, 0); }
    }
    thread::spawn(|| {
        thread::sleep(Duration::from_millis(400));
        let _ = Command::new("rundll32")
    });
    thread::spawn(|| loop {
        thread::sleep(Duration::from_secs(3));
        if now_secs().saturating_sub(LAST_BEAT.load(Ordering::SeqCst)) > 15 {
            std::process::exit(0);
        }
    });

    let job = Arc::new(Mutex::new(Job::default()));
    let listener = TcpListener::bind(("127.0.0.1", PORT)).expect("bind");
    for stream in listener.incoming() {
        let mut stream = match stream { Ok(s) => s, Err(_) => continue };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let job = Arc::clone(&job);
        thread::spawn(move || {
            let (method, path, body) = read_request(&mut stream);
            let path = path.split('?').next().unwrap_or("/").to_string();
            match (method.as_str(), path.as_str()) {
                ("GET", "/") => { touch(); send(&mut stream, "text/html; charset=utf-8", HTML.as_bytes()); }
                ("GET", "/api/heartbeat") => { touch(); send(&mut stream, "application/json", b"{\"ok\":true}"); }
                ("GET", "/api/mynet") => {
                    send(&mut stream, "application/json; charset=utf-8",
                         format!("{{\"cidr\":\"{}\"}}", my_network()).as_bytes());
                }
                ("GET", "/api/status") => {
                    let j = job.lock().unwrap();
                    send(&mut stream, "application/json; charset=utf-8", status_json(&j).as_bytes());
                }
                ("POST", "/api/scan") => {
                    let running = job.lock().unwrap().running;
                    if running {
                        send(&mut stream, "application/json; charset=utf-8",
                             "{\"error\":\"Сканирование уже идёт\"}".as_bytes());
                        return;
                    }
                    let mut cidr = json_get(&body, "cidr");
                    if cidr.trim().is_empty() { cidr = my_network(); }
                    let job2 = Arc::clone(&job);
                    thread::spawn(move || run_scan(job2, cidr));
                    send(&mut stream, "application/json", b"{\"ok\":true}");
                }
                _ => { let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"); }
            }
        });
    }
}
