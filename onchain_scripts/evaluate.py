# Author: DanyTech
"""evaluate.py -- bulk-run a list of already-formed ForkSploit commands.

Reads `target.txt` (one FULL command line per line, e.g.
`./target/release/forksploit evm -t <addr> -c etc -u <rpc> ...`) and runs
each under a 30-minute timeout, in parallel. Writes `slow.txt` (mean
exec/sec < 500), `solution.txt` ("Found a solution" in stdout) and
`crash.txt` (a Rust panic backtrace) for later triage.

There is no `--help`/argparse: the input file IS the interface. The
binary path is part of each line, never assumed -- this script does not
pick a binary for you.
"""
import os
import shlex
import sys
from multiprocessing import Pool
import subprocess

if not os.path.exists('target.txt'):
    print('No target.txt file found. Create one with one full command per line.')
    sys.exit(1)


def clip(content):
    if len(content) > 10000:
        return content[-9999:]
    return content

def run(target):
    if not target.strip():
        return
    # target.txt is a list of commands, but it is still an external file:
    # never hand it to a shell. shlex.split keeps the same argument shape
    # without letting a line execute arbitrary shell metacharacters.
    cmd = ["timeout", "30m", *shlex.split(target)]
    print(" ".join(cmd))
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stdout, stderr = process.communicate()

    print("exit code: ", process.returncode)
    # print("stderr: ", stderr.decode('utf-8'))

    exec_sec = []
    for i in stdout.decode('utf-8').split('\n'):
        if 'exec/sec: ' in i:
            exec_sec.append(int(i.split('exec/sec: ')[1].split(' ')[0]))

    if len(exec_sec) != 0:
        mean_exec_sec = sum(exec_sec) / len(exec_sec)
        if mean_exec_sec < 500:
            with open("slow.txt", "a") as f:
                f.write('------------------------\n')
                # f.write(cmd + '\n')
                f.write(target + '\n')
                f.write(clip(stdout.decode('utf-8')) + '\n')
                f.write('------------------------\n')

    if "Found a solution" in stdout.decode('utf-8'):
        with open("solution.txt", "a") as f:
            f.write('------------------------\n')
            # f.write(cmd + '\n')
            f.write(target + '\n')
            f.write(clip(stdout.decode('utf-8')) + '\n')
            f.write('------------------------\n')

    if "`RUST_BACKTRACE=1`" in stderr.decode('utf-8'):
        with open("crash.txt", "a") as f:
            f.write('------------------------\n')
            # f.write(cmd + '\n')
            f.write(target + '\n')
            f.write(clip(stderr.decode('utf-8')) + '\n')
            f.write('------------------------\n')



# run('0x007FE7c498A2Cf30971ad8f2cbC36bd14Ac51157')
if __name__ == "__main__":
    with Pool(3) as p:
        p.map(run, open('target.txt', 'r').read().split('\n'))
