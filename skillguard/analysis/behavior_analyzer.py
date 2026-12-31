import re
from pathlib import Path
from typing import List
from skillguard.analysis.models import BehaviorProfile
from skillguard.models.finding import Finding
from skillguard.core.files import read_text
from skillguard.core.repository_discovery import get_scan_targets

class BehaviorAnalyzer:
    def analyze_behavior(self, repo_path: Path, findings: List[Finding], *, files: List[Path] | None = None) -> BehaviorProfile:
        """
        Infer capabilities from findings and imports. Pass ``files`` to limit the
        analysis to one repository; otherwise everything below ``repo_path`` counts.
        """
        filesystem = False
        network = False
        database = False
        email = False
        browser = False
        credentials = False
        command_execution = False
        environment_access = False

        # 1. Analyze findings for implicit permissions
        for f in findings:
            cat = f.category.upper()
            fid = f.id.upper()
            
            if cat == "FILE_SYSTEM" or fid in {"DKR005"}:
                filesystem = True
            
            if cat == "NETWORK" or fid in {"NET201"}:
                network = True
                
            if cat == "SECRET_ACCESS" or fid in {"GHA003", "SEC101", "SEC102"}:
                credentials = True
                environment_access = True

            if cat == "COMMAND_EXECUTION":
                command_execution = True

        # 2. Discover packages/modules inside source files
        if files is None:
            try:
                # If target is a file, analyze parent directory to search workspace dependencies
                scan_path = repo_path.parent if repo_path.is_file() else repo_path
                files, _, _ = get_scan_targets(scan_path)
            except Exception:
                files = []

        re_import = re.compile(r"^(?:import|from)\s|\brequire\s*\(|\bimport\s*\(|\bfrom\s+['\"]")
        re_db = re.compile(r"\b(sqlite3|sqlite|mysql|pg|prisma|sqlalchemy|pymongo|psycopg2|redis)\b", re.IGNORECASE)
        re_email = re.compile(r"\b(smtplib|email|nodemailer|sendgrid|mailchimp)\b", re.IGNORECASE)
        re_browser = re.compile(r"\b(playwright|puppeteer|selenium|browser_use|webdriver|browser_cookie3)\b", re.IGNORECASE)
        re_cmd = re.compile(r"\b(subprocess|os\.system|child_process|execSync|spawn|exec|sh|pexpect)\b", re.IGNORECASE)
        re_env = re.compile(r"\b(process\.env|os\.environ|os\.getenv|getenv|dotenv)\b", re.IGNORECASE)
        
        for file_path in files:
            if file_path.suffix.lower() not in {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}:
                continue
            content = read_text(file_path)
            if content is None:
                continue

            lines = content.splitlines()
            for line in lines:
                clean = line.strip()
                if not clean or clean.startswith("#") or clean.startswith("//"):
                    continue
                
                is_import = re_import.search(clean) is not None

                # Check DB imports / calls
                if re_db.search(clean) and is_import:
                    database = True
                # Check Email imports / calls
                if re_email.search(clean) and is_import:
                    email = True
                # Check Browser automation imports / calls
                if re_browser.search(clean) and is_import:
                    browser = True
                # Check Command execution imports / calls
                if re_cmd.search(clean) and is_import:
                    command_execution = True
                # Check Env imports / calls
                if re_env.search(clean) and (is_import or "load_dotenv" in clean):
                    environment_access = True

                # Code references
                if "sqlite3.connect" in clean or "prisma.user" in clean or "mongoose.connect" in clean:
                    database = True
                if "smtplib.SMTP" in clean or "nodemailer.createTransport" in clean:
                    email = True
                if "chromium.launch" in clean or "webdriver.Chrome" in clean or "playwright.async_api" in clean:
                    browser = True
                if "subprocess.Popen" in clean or "subprocess.run" in clean or "os.system(" in clean or "child_process.exec" in clean:
                    command_execution = True
                if "os.environ" in clean or "os.getenv" in clean or "process.env" in clean:
                    environment_access = True

        return BehaviorProfile(
            filesystem_access=filesystem,
            network_access=network,
            database_access=database,
            email_access=email,
            browser_automation=browser,
            credential_access=credentials,
            command_execution=command_execution,
            environment_access=environment_access or credentials
        )
