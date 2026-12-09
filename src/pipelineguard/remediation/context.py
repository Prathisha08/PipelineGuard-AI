"""
PipelineGuard AI - Code Context Extraction Engine
Inspects surrounding code context, AST structures, imports, and scopes
to inform safe, context-aware remediation.
"""

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Any


@dataclass
class CodeContext:
    file_path: str
    target_line: int
    raw_target_line: str
    surrounding_before: List[str] = field(default_factory=list)
    surrounding_after: List[str] = field(default_factory=list)
    enclosing_function: Optional[str] = None
    enclosing_class: Optional[str] = None
    imported_modules: Set[str] = field(default_factory=set)
    indentation: str = ""
    is_python: bool = False
    ast_tree: Optional[Any] = None
    syntax_valid: bool = True


class CodeContextExtractor:
    """Extracts contextual information from source code files surrounding a finding."""

    @staticmethod
    def extract_context(file_path: Path, line_no: int, window: int = 6) -> Optional[CodeContext]:
        if not file_path.exists() or not file_path.is_file():
            return None

        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()
        except Exception:
            return None

        if line_no < 1 or line_no > len(lines):
            return None

        raw_line = lines[line_no - 1]
        start_idx = max(0, line_no - 1 - window)
        end_idx = min(len(lines), line_no + window)

        before = lines[start_idx:line_no - 1]
        after = lines[line_no:end_idx]

        # Determine indentation
        indent = ""
        for char in raw_line:
            if char in (" ", "\t"):
                indent += char
            else:
                break

        ctx = CodeContext(
            file_path=str(file_path),
            target_line=line_no,
            raw_target_line=raw_line,
            surrounding_before=before,
            surrounding_after=after,
            indentation=indent,
            is_python=file_path.suffix.lower() in {".py", ".pyw"},
        )

        if ctx.is_python:
            try:
                tree = ast.parse(content, filename=str(file_path))
                ctx.ast_tree = tree
                ctx.syntax_valid = True

                # Collect imports
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            ctx.imported_modules.add(alias.name.split(".")[0])
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        ctx.imported_modules.add(node.module.split(".")[0])

                # Find enclosing function / class
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if hasattr(node, "lineno") and hasattr(node, "end_lineno"):
                            if node.lineno <= line_no <= (node.end_lineno or node.lineno):
                                ctx.enclosing_function = node.name
                    elif isinstance(node, ast.ClassDef):
                        if hasattr(node, "lineno") and hasattr(node, "end_lineno"):
                            if node.lineno <= line_no <= (node.end_lineno or node.lineno):
                                ctx.enclosing_class = node.name
            except SyntaxError:
                ctx.syntax_valid = False

        return ctx
