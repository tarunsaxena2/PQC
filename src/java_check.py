"""
java_check.py - use a JDK (if there is one) to check Java patches (Solo plan, Day 20).

    jdk_available()                          javac and java 11+ on PATH
    find_bc_jar()                            BouncyCastle jar: $PQC_BC_JAR, lib/, ~/.m2
    syntax_check(files)                      parse only: (True/False, errors) or (None, reason) without a JDK
    compile_and_run(files, main, jar)        javac + java: (ok, output)

The syntax check uses the compiler's own parser (JavacTask.parse), so it reports syntax errors only:
a missing class or package is not an error there. Compiling and running needs the BouncyCastle jar
(org.bouncycastle:bcprov-jdk18on, 1.79 or newer).
"""
import glob
import os
import re
import shutil
import subprocess
import tempfile

_CHECKER = '''import com.sun.source.util.JavacTask;
import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

public class JavaSyntaxCheck {
    public static void main(String[] args) throws Exception {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        DiagnosticCollector<JavaFileObject> diags = new DiagnosticCollector<>();
        List<File> files = new ArrayList<>();
        for (String a : args) files.add(new File(a));
        try (StandardJavaFileManager fm = compiler.getStandardFileManager(diags, null, null)) {
            JavacTask task = (JavacTask) compiler.getTask(null, fm, diags, Arrays.asList("-proc:none"), null,
                    fm.getJavaFileObjectsFromFiles(files));
            task.parse();
        }
        int errors = 0;
        for (Diagnostic<? extends JavaFileObject> d : diags.getDiagnostics()) {
            if (d.getKind() == Diagnostic.Kind.ERROR) {
                errors++;
                System.out.println(d.getSource().getName() + ":" + d.getLineNumber() + ": " + d.getMessage(null));
            }
        }
        System.exit(errors == 0 ? 0 : 1);
    }
}
'''
_checker_dir = None


def _run(cmd, cwd, timeout, limit=1500):
    try:
        run = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "timeout after %s s" % timeout
    except OSError as exc:
        return False, str(exc)
    return run.returncode == 0, (run.stdout + run.stderr).strip()[-limit:]


def java_major():
    """Major version of `java`, or 0 when there is none."""
    java = shutil.which("java")
    if not java:
        return 0
    try:
        out = subprocess.run([java, "-version"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return 0
    m = re.search(r'version "(\d+)(?:\.(\d+))?', out.stderr + out.stdout)
    if not m:
        return 0
    major = int(m.group(1))
    return int(m.group(2) or 0) if major == 1 else major


def jdk_available():
    """True when javac exists and java is version 11 or newer."""
    return bool(shutil.which("javac")) and java_major() >= 11


def find_bc_jar():
    """Path of a BouncyCastle jar (bcprov, 1.79+) or None. $PQC_BC_JAR wins, then lib/, then ~/.m2."""
    env = os.environ.get("PQC_BC_JAR")
    if env:
        return env if os.path.isfile(env) else None
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    patterns = [os.path.join(here, "lib", "bcprov*.jar"), os.path.join(here, "data", "lib", "bcprov*.jar"),
                os.path.join(os.path.expanduser("~"), ".m2", "repository", "org", "bouncycastle",
                             "bcprov-jdk18on", "*", "bcprov-jdk18on-*.jar")]
    for pattern in patterns:
        hits = sorted(h for h in glob.glob(pattern) if not h.endswith(("-sources.jar", "-javadoc.jar")))
        if hits:
            return hits[-1]
    return None


def _write(files, folder):
    paths = []
    for rel, text in files.items():
        path = os.path.join(folder, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        paths.append(path)
    return paths


def _checker():
    global _checker_dir
    if _checker_dir and os.path.isfile(os.path.join(_checker_dir, "JavaSyntaxCheck.class")):
        return _checker_dir, ""
    folder = tempfile.mkdtemp(prefix="pqc_javacheck_")
    src = os.path.join(folder, "JavaSyntaxCheck.java")
    with open(src, "w", encoding="utf-8") as fh:
        fh.write(_CHECKER)
    ok, out = _run(["javac", "-proc:none", "-d", folder, src], folder, 120)
    if not ok:
        shutil.rmtree(folder, ignore_errors=True)
        return None, out
    _checker_dir = folder
    return folder, ""


def syntax_check(files, timeout=60):
    """Parse the files {relative path: text}. (True, "") ok, (False, errors), (None, reason) without a JDK."""
    if not jdk_available():
        return None, "no JDK 11+ (javac and java) found on PATH"
    checker, err = _checker()
    if checker is None:
        return None, "could not build the syntax checker: " + err
    with tempfile.TemporaryDirectory(prefix="pqc_java_") as folder:
        paths = _write(files, folder)
        ok, out = _run(["java", "-cp", checker, "JavaSyntaxCheck"] + paths, folder, timeout)
    return ok, out.replace(folder, "").strip()


def compile_and_run(files, main, jar, timeout=120, args=()):
    """javac every .java file in `files` against `jar`, then run class `main`. Returns (ok, output)."""
    with tempfile.TemporaryDirectory(prefix="pqc_java_") as folder:
        paths = [p for p in _write(files, folder) if p.endswith(".java")]
        out_dir = os.path.join(folder, "_classes")
        os.makedirs(out_dir)
        ok, out = _run(["javac", "-nowarn", "-proc:none", "-cp", jar, "-d", out_dir] + paths, folder, timeout)
        if not ok:
            return False, "javac failed: " + out.replace(folder, "")
        return _run(["java", "-cp", out_dir + os.pathsep + jar, main] + list(args), folder, timeout, limit=500000)
