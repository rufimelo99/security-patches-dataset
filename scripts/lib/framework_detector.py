"""Framework detection from code diffs and file metadata.

Detects web frameworks, frontend frameworks, CSS frameworks, and databases
without cloning repositories. Uses pattern matching on code_changes and files.
"""

import re


class FrameworkDetector:
    """Detect frameworks from code diffs and file metadata without cloning repos."""

    PATTERNS = {
        # Python backends
        "django": {
            "imports": [r"from\s+django", r"import\s+django"],
            "config": ["settings.py", "manage.py", "wsgi.py", "asgi.py"],
            "files": [".py"],
        },
        "flask": {
            "imports": [r"from\s+flask\s+import", r"from\s+flask_", r"import\s+flask"],
            "config": ["app.py", "config.py", "wsgi.py"],
            "files": [".py"],
        },
        "fastapi": {
            "imports": [r"from\s+fastapi", r"import\s+fastapi"],
            "config": ["main.py", "api.py"],
            "files": [".py"],
        },
        # JavaScript backends
        "express": {
            "imports": [
                r'require\([\'"]express',
                r'from\s+[\'"]express',
                r"import\s+express",
            ],
            "config": ["package.json", "server.js", "index.js", "app.js"],
            "files": [".js", ".ts"],
        },
        "nestjs": {
            "imports": [r"@nestjs/", r'from\s+[\'"]@nestjs', r'require\([\'"]@nestjs'],
            "config": ["nest-cli.json", "package.json"],
            "files": [".ts", ".js"],
        },
        # Frontend frameworks
        "react": {
            "imports": [
                r'from\s+[\'"]react[\'"]',
                r"import\s+React",
                r'require\([\'"]react[\'"]',
                r"from\s+\'react\'",
            ],
            "config": ["package.json", "tsconfig.json", "next.config.js"],
            "files": [".jsx", ".tsx"],
        },
        "vue": {
            "imports": [
                r'from\s+[\'"]vue[\'"]',
                r"import\s+Vue",
                r'require\([\'"]vue[\'"]',
            ],
            "config": ["package.json", "vite.config.js", "nuxt.config.js"],
            "files": [".vue"],
        },
        "angular": {
            "imports": [
                r'from\s+[\'"]@angular/',
                r'import\s*{.*}\s*from\s+[\'"]@angular',
            ],
            "config": ["angular.json", "package.json"],
            "files": [".ts", ".tsx"],
        },
        "svelte": {
            "imports": [
                r'from\s+[\'"]svelte[\'"]',
                r"svelte:",
            ],
            "config": ["svelte.config.js", "package.json"],
            "files": [".svelte"],
        },
        "solid": {
            "imports": [
                r'from\s+[\'"]solid-js[\'"]',
                r"createSignal",
                r"createEffect",
            ],
            "config": ["package.json", "vite.config.js"],
            "files": [".tsx", ".jsx"],
        },
        # CSS Frameworks
        "tailwind": {
            "imports": [r"@tailwind", r'from\s+[\'"]tailwindcss'],
            "config": ["tailwind.config.js", "tailwind.config.ts", "postcss.config.js"],
            "files": [".css"],
        },
        "bootstrap": {
            "imports": [
                r'from\s+[\'"]bootstrap[\'"]',
                r'require\([\'"]bootstrap',
                r"import\s+.*bootstrap",
            ],
            "config": ["package.json", "bootstrap.json"],
            "files": [".scss", ".css", ".html"],
        },
        # Databases
        "postgresql": {
            "patterns": [
                r"\bpostgres(?:ql)?\b",
                r"psycopg2",
                r"pg\.",
                r"postgresql://",
                r"DBAdapter.*postgres",
                r"@nestjs/typeorm.*postgres",
            ],
            "config": ["requirements.txt", "package.json"],
        },
        "mysql": {
            "patterns": [
                r"\bmysql\b",
                r"pymysql",
                r"mysql2",
                r"mysql://",
                r"MariaDB",
            ],
            "config": ["requirements.txt", "package.json"],
        },
        "sqlite": {
            "patterns": [
                r"sqlite3",
                r"sqlite://",
                r"\.db\b",
                r"\.sqlite",
            ],
            "config": ["requirements.txt", "package.json"],
        },
        "mongodb": {
            "patterns": [
                r"\bmongodb\b",
                r"mongoose",
                r"pymongo",
                r"mongo\.",
            ],
            "config": ["requirements.txt", "package.json"],
        },
        "redis": {
            "patterns": [
                r"\bredis\b",
                r"aioredis",
                r"ioredis",
                r"redis://",
                r"cache\.redis",
            ],
            "config": ["requirements.txt", "package.json"],
        },
    }

    def detect(self, code_changes, files_dict):
        """
        Detect frameworks from code diff and file list.

        Args:
            code_changes: String of diff/patch (from code_changes column)
            files_dict: Dict of files or string representation (from files column)

        Returns:
            Dict with detected frameworks by category
        """
        detected = {
            "backends": [],
            "frontends": [],
            "css": [],
            "databases": [],
        }

        if not code_changes and not files_dict:
            return detected

        # Combine all text to search in
        search_text = str(code_changes or "") + "\n" + str(files_dict or "")
        search_text_lower = search_text.lower()

        # Check each framework
        for framework, patterns in self.PATTERNS.items():
            category = self._get_category(framework)

            # Check imports (code patterns)
            if "imports" in patterns:
                for pattern in patterns["imports"]:
                    if re.search(pattern, search_text_lower, re.IGNORECASE):
                        detected[category].append(framework)
                        break
                else:
                    # If imports not found, check other patterns
                    if self._check_framework(
                        framework, patterns, search_text_lower, files_dict
                    ):
                        detected[category].append(framework)
                    continue

            # Check patterns (mainly for databases)
            elif "patterns" in patterns:
                for pattern in patterns["patterns"]:
                    if re.search(pattern, search_text_lower, re.IGNORECASE):
                        detected[category].append(framework)
                        break

        return detected

    @staticmethod
    def _check_framework(framework, patterns, search_text_lower, files_dict):
        """Check config files and file extensions."""
        # Check config files
        if "config" in patterns and isinstance(files_dict, dict):
            for config in patterns["config"]:
                if any(config in f.lower() for f in files_dict.keys()):
                    return True

        # Check file extensions
        if "files" in patterns and isinstance(files_dict, dict):
            for ext in patterns["files"]:
                if any(f.lower().endswith(ext) for f in files_dict.keys()):
                    return True

        return False

    @staticmethod
    def _get_category(framework):
        """Categorize framework."""
        backends = {"django", "flask", "fastapi", "express", "nestjs"}
        frontends = {"react", "vue", "angular", "svelte", "solid"}
        css = {"tailwind", "bootstrap"}
        databases = {"postgresql", "mysql", "sqlite", "mongodb", "redis"}

        if framework in backends:
            return "backends"
        elif framework in frontends:
            return "frontends"
        elif framework in css:
            return "css"
        elif framework in databases:
            return "databases"
        return "other"
