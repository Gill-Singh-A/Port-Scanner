#!/usr/bin/env python3

import socket
from random import uniform, shuffle
from tqdm import tqdm
from shlex import split
from datetime import date
from argparse import ArgumentParser
from pickle import load, dump
from queue import Queue, Empty
from threading import Thread, Lock
from subprocess import run, DEVNULL
from colorama import Fore, Back, Style
from time import strftime, localtime, time, sleep

status_color = {
    '+': Fore.GREEN,
    '-': Fore.RED,
    '*': Fore.YELLOW,
    ':': Fore.CYAN,
    ' ': Fore.WHITE,
}

ping_hosts = False
lock = Lock()
thread_count = 100
delay = 0.0
jitter = 0.0
round_robin = False

def get_time():
    return strftime("%H:%M:%S", localtime())
def display(status, data, return_string=False):
    if return_string:
        return f"{status_color[status]}[{status}] {Fore.BLUE}[{date.today()} {get_time()}] {status_color[status]}{Style.BRIGHT}{data}{Fore.RESET}{Style.RESET_ALL}"
    print(f"{status_color[status]}[{status}] {Fore.BLUE}[{date.today()} {get_time()}] {status_color[status]}{Style.BRIGHT}{data}{Fore.RESET}{Style.RESET_ALL}")

def get_arguments():
    description = "Port Scanner"
    parser = ArgumentParser(description=description)
    parser.add_argument('-t', "--target", type=str, help="IP Address/Addresses of the Target/Targets to scan Ports (seperated by ',')")
    parser.add_argument('-p', "--port", type=str, help="Port/Ports (seperated by ',') to scan")
    parser.add_argument('-s', "--port-range", type=str, help="Range of Ports to scan (seperated by '-', start-stop)")
    parser.add_argument('-P', "--ping", action="store_true", help=f"Ping to check Alive Hosts (True/False, Default={ping_hosts})", default=ping_hosts)
    parser.add_argument('-d', "--timeout", type=float, help="Timeout for Single Port Scan")
    parser.add_argument('-D', "--delay", type=float, help=f"Delay (in seconds) between each Port Scan (Default={delay})", default=delay)
    parser.add_argument('-j', "--jitter", type=float, help=f"Random Jitter (in seconds) applied symmetrically as Delay +/- Jitter between each Port Scan (Default={jitter})", default=jitter)
    parser.add_argument('-R', "--round-robin", action="store_true", help=f"Round-robin scan order: interleave (host, port) probes across all hosts (random host order per cycle, random ports) instead of finishing one host before the next. Spreads load so each host sees far fewer probes per second. Pair with -T 1 -D/-j for a precise global rate (Default={round_robin})", default=round_robin)
    parser.add_argument('-T', "--threads", type=int, help=f"Number of Threads for Port Scanning (Default={thread_count})", default=thread_count)
    parser.add_argument('-l', "--load", type=str, help="Load Targets from a file")
    parser.add_argument('-r', "--read", type=str, help="File to read a Previous Scan Result")
    parser.add_argument('-w', "--write", type=str, help="Dump the output to a File (Optional)", default=f"{date.today()} {strftime('%H_%M_%S', localtime())}")
    return parser.parse_args()

class PortScanner():
    def __init__(self, hosts, ports=None, thread_count=100, ping_hosts=False, timeout=None, delay=0.0, jitter=0.0, round_robin=False):
        self.hosts = hosts
        self.timeout = timeout
        self.delay = delay
        self.jitter = jitter
        self.round_robin = round_robin
        self.ports = list(range(0, 65537)) if ports == None else ports
        self.thread_count = thread_count
        self.ping_hosts = ping_hosts
        self.up_hosts = []
        self.down_hosts = []
        self.open_ports = {host:[] for host in self.hosts}
    def checkHost(self, host, count=4, timeout=2):
        return run(split(f"ping -w {timeout} -c {count} {host}"), shell=False, stdout=DEVNULL, stderr=DEVNULL).returncode == 0
    def checkHosts(self, queue):
        while True:
            try:
                host = queue.get_nowait()
            except Empty:
                break
            if self.checkHost(host):
                with lock:
                    self.bar.write(display('+', f"Host {Back.MAGENTA}{host}{Back.RESET} Alive", return_string=True))
                    self.bar.update(1)
                    self.up_hosts.append(host)
            else:
                with lock:
                    self.down_hosts.append(host)
    def checkPort(self, host, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if self.timeout != None:
                sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except:
            return False
    def scanner(self, queue, ports):
        while True:
            try:
                host = queue.get_nowait()
            except Empty:
                break
            for index, port in enumerate(ports):
                status = self.checkPort(host, port)
                if status:
                    with lock:
                        self.bar.write(display(':', f"Open => {Back.MAGENTA}{host}:{port}{Back.RESET}", return_string=True))
                        self.open_ports[host].append(port)
                self.bar.update(1)
                if (self.delay or self.jitter) and index != len(ports) - 1:
                    # Symmetric jitter: wait delay +/- jitter (e.g. 10s delay, 2s
                    # jitter => a random wait in [8, 12]s), clamped at 0 so a jitter
                    # larger than the delay can never produce a negative sleep.
                    sleep(max(0.0, self.delay + uniform(-self.jitter, self.jitter)))
    def build_round_robin(self):
        # Interleave (host, port) probes across hosts: random port order per host,
        # then round-robin over hosts (random host order each cycle) so consecutive
        # probes land on different hosts. No single host is swept back-to-back, so
        # its per-second probe rate is 1/Nth of the global rate (N = active hosts).
        pools = {host: list(self.ports) for host in self.hosts}
        for host in pools:
            shuffle(pools[host])
        order = []
        while any(pools.values()):
            active = [host for host in self.hosts if pools[host]]
            shuffle(active)
            for host in active:
                order.append((host, pools[host].pop()))
        return order
    def scanner_round_robin(self, queue):
        while True:
            try:
                host, port = queue.get_nowait()
            except Empty:
                break
            if self.checkPort(host, port):
                with lock:
                    self.bar.write(display(':', f"Open => {Back.MAGENTA}{host}:{port}{Back.RESET}", return_string=True))
                    self.open_ports[host].append(port)
            self.bar.update(1)
            # Pace between probes (symmetric delay +/- jitter, clamped at 0). With
            # -T 1 this is the exact global inter-probe interval; skipped on the
            # last probe so the scan doesn't end on a dead wait.
            if (self.delay or self.jitter) and not queue.empty():
                sleep(max(0.0, self.delay + uniform(-self.jitter, self.jitter)))
    def scan(self):
        t1 = time()
        if self.ping_hosts:
            threads = []
            self.bar = tqdm(desc="Pinging Hosts", position=0, total=len(self.hosts), unit="host", dynamic_ncols=True)
            queue = Queue()
            for host in self.hosts:
                queue.put(host)
            for thread_index in range(self.thread_count):
                threads.append(Thread(target=self.checkHosts, args=(queue, )))
                threads[-1].start()
            for thread in threads:
                thread.join()
            self.bar.refresh()
            self.bar.close()
            self.hosts = [host for host in self.hosts if host not in self.down_hosts]
            self.open_ports = {host: [] for host in self.hosts}
            display('+', f"Total Alive Hosts = {Back.MAGENTA}{len(self.open_ports)}{Back.RESET}")
        mode = "Round-Robin" if self.round_robin else f"{self.thread_count} Threads"
        display(':', f"Starting Port Scanning {Back.MAGENTA}{mode}{Back.RESET}")
        threads = []
        queue = Queue()
        self.bar = tqdm(desc="Port Scanning", position=0, total=len(self.hosts) * len(self.ports), unit="port", dynamic_ncols=True)
        if self.round_robin:
            # One interleaved (host, port) work queue shared by all threads.
            for item in self.build_round_robin():
                queue.put(item)
            worker = lambda: self.scanner_round_robin(queue)
        else:
            # One host per work item; each thread sweeps a whole host's ports.
            for host in self.hosts:
                queue.put(host)
            worker = lambda: self.scanner(queue, self.ports)
        for thread_index in range(self.thread_count):
            threads.append(Thread(target=worker))
            threads[-1].start()
        for thread in threads:
            thread.join()
        self.bar.refresh()
        self.bar.close()
        t2 = time()
        return self.open_ports, self.down_hosts, t2-t1

if __name__ == "__main__":
    data = get_arguments()
    if data.read:
        try:
            with open(data.read, 'rb') as file:
                result = load(file)
        except FileNotFoundError:
            display('-', "File not Found!")
            exit(0)
        except:
            display('-', "Error in Reading the File")
            exit(0)
        for target, open_ports in result["port_scan"].items():
            for port in open_ports:
                display(':', f"Open => {Back.MAGENTA}{target}:{port}{Back.RESET}")
        print(Fore.RESET)
        exit(0)
    if not data.target:
        if not data.load:
            display('-', f"Please specifiy a Target")
            exit(0)
        else:
            try:
                with open(data.load, 'r') as file:
                    file_data = file.read().split('\n')
                data.target = [target for target in file_data if target != '']
            except FileNotFoundError:
                display('-', "File not Found!")
                exit(0)
            except:
                display('-', "Error in Reading the File")
                exit(0)
    else:
        data.target = data.target.split(',')
    if not data.port:
        if not data.port_range:
            ports  = list(range(0, 65537))
        else:
            start_port, stop_port = data.port_range.split('-')
            start_port = int(start_port.strip())
            stop_port = int(stop_port.strip())
            ports = list(range(start_port, stop_port+1))
    elif ',' not in data.port:
        ports = [int(data.port)]
    else:
        ports = data.port.split(',')
        ports = [int(port.strip()) for port in ports]
    result = {}
    scanner = PortScanner(data.target, ports=ports, thread_count=data.threads, ping_hosts=data.ping, timeout=data.timeout, delay=data.delay, jitter=data.jitter, round_robin=data.round_robin)
    display(':', f"Starting Port Scan on {Back.MAGENTA}{len(data.target)} Targets{Back.RESET} for {Back.MAGENTA}{len(ports)}{Back.RESET} ports with {Back.MAGENTA}{data.threads} Threads{Back.RESET} ")
    if data.round_robin:
        display(':', f"Scan order: {Back.MAGENTA}Round-Robin{Back.RESET} (interleaved across hosts; each host sees ~1/{len(data.target)} of the probe rate)")
    if data.delay or data.jitter:
        display(':', f"Pacing each Port Scan with {Back.MAGENTA}{data.delay}s Delay{Back.RESET} +/- {Back.MAGENTA}{data.jitter}s Jitter{Back.RESET}")
    result, host_down, time_taken = scanner.scan()
    display('+', f"Port Scan Finished!\n")
    display(':', f"Time Taken for Full Scan = {Back.MAGENTA}{time_taken}{Back.RESET}\n")
    if data.write:
        with open(data.write, 'wb') as file:
            dump({"port_scan": result, "host_down": host_down, "time_taken": time_taken}, file)