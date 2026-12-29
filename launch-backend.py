import subprocess, os
base = os.path.dirname(os.path.abspath(__file__))
out = open(os.path.join(base, "server.log"), "ab")
err = open(os.path.join(base, "server.err.log"), "ab")
flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP | 0x01000000  # CREATE_BREAKAWAY_FROM_JOB
p = subprocess.Popen(
    [os.path.join(base, ".venv310", "Scripts", "pythonw.exe"), "sf.py", "-l", "127.0.0.1:5051"],
    cwd=base, stdout=out, stderr=err, stdin=subprocess.DEVNULL, creationflags=flags,
)
print("PID", p.pid)
