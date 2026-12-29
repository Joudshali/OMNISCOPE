import subprocess, os
base = os.path.dirname(os.path.abspath(__file__))
out = open(os.path.join(base, "easy.log"), "ab")
err = open(os.path.join(base, "easy.err.log"), "ab")
flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP | 0x01000000
p = subprocess.Popen(
    [os.path.join(base, ".venv310", "Scripts", "pythonw.exe"), "easy_app.py"],
    cwd=base, stdout=out, stderr=err, stdin=subprocess.DEVNULL, creationflags=flags,
)
print("PID", p.pid)
