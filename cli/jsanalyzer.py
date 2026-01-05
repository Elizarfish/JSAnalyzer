#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
JS Analyzer CLI - JavaScript static analysis tool
Extract endpoints, URLs, secrets, emails and file references from JS files.

Usage:
    jsanalyzer file.js                    # Analyze local file
    jsanalyzer *.js                       # Analyze multiple files
    jsanalyzer -u https://site.com/app.js # Analyze from URL
    cat file.js | jsanalyzer -            # Read from stdin
    jsanalyzer file.js -o json            # JSON output
    jsanalyzer file.js --secrets-only     # Only show secrets
"""

import argparse
import json
import sys
import os
import glob
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional, Tuple
from queue import Queue

try:
    import urllib.request
    import ssl
    HAS_URLLIB = True
except ImportError:
    HAS_URLLIB = False

from engine import JSAnalyzerEngine

# Version
__version__ = "1.0.0"

# ANSI colors
class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    GRAY = "\033[90m"

    @classmethod
    def disable(cls):
        cls.RESET = ""
        cls.BOLD = ""
        cls.RED = ""
        cls.GREEN = ""
        cls.YELLOW = ""
        cls.BLUE = ""
        cls.MAGENTA = ""
        cls.CYAN = ""
        cls.GRAY = ""


def print_banner():
    """Print tool banner."""
    banner = f"""{Colors.CYAN}
     ╦╔═╗  ╔═╗╔╗╔╔═╗╦  ╦ ╦╔═╗╔═╗╦═╗
     ║╚═╗  ╠═╣║║║╠═╣║  ╚╦╝╔═╝║╣ ╠╦╝
    ╚╝╚═╝  ╩ ╩╝╚╝╩ ╩╩═╝ ╩ ╚═╝╚═╝╩╚═{Colors.RESET}
    {Colors.GRAY}JavaScript Static Analysis Tool v{__version__}{Colors.RESET}
    """
    print(banner)


def fetch_url(url: str, timeout: int = 30, quiet: bool = False) -> Tuple[str, Optional[str]]:
    """Fetch content from URL. Returns (url, content)."""
    if not HAS_URLLIB:
        return (url, None)

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as response:
            content = response.read().decode('utf-8', errors='ignore')
            return (url, content)
    except Exception as e:
        if not quiet:
            print(f"{Colors.RED}[!] Failed: {url} - {e}{Colors.RESET}", file=sys.stderr)
        return (url, None)


def fetch_urls_parallel(urls: List[str], concurrency: int = 10, timeout: int = 30, quiet: bool = False) -> List[Tuple[str, str]]:
    """Fetch multiple URLs in parallel."""
    results = []
    total = len(urls)
    completed = 0
    lock = threading.Lock()

    def update_progress():
        nonlocal completed
        with lock:
            completed += 1
            if not quiet:
                print(f"\r{Colors.GRAY}[*] Progress: {completed}/{total} URLs{Colors.RESET}", end="", file=sys.stderr)

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = {executor.submit(fetch_url, url, timeout, True): url for url in urls}

        for future in as_completed(futures):
            url, content = future.result()
            update_progress()
            if content:
                source = url.split('/')[-1].split('?')[0] or url
                results.append((source, content))

    if not quiet:
        print(file=sys.stderr)  # newline after progress

    return results


def read_file(path: str) -> Optional[str]:
    """Read content from file."""
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            return f.read()
    except Exception as e:
        print(f"{Colors.RED}[!] Failed to read {path}: {e}{Colors.RESET}", file=sys.stderr)
        return None


def format_text_output(results: Dict[str, List], args) -> str:
    """Format results as colored text."""
    output = []

    categories = [
        ("endpoints", "Endpoints", Colors.GREEN),
        ("urls", "URLs", Colors.BLUE),
        ("secrets", "Secrets", Colors.RED),
        ("emails", "Emails", Colors.MAGENTA),
        ("files", "Files", Colors.YELLOW),
    ]

    # Filter categories based on args
    if args.endpoints_only:
        categories = [c for c in categories if c[0] == "endpoints"]
    elif args.urls_only:
        categories = [c for c in categories if c[0] == "urls"]
    elif args.secrets_only:
        categories = [c for c in categories if c[0] == "secrets"]
    elif args.emails_only:
        categories = [c for c in categories if c[0] == "emails"]
    elif args.files_only:
        categories = [c for c in categories if c[0] == "files"]

    for key, title, color in categories:
        items = results.get(key, [])
        if not items:
            continue

        output.append(f"\n{color}{Colors.BOLD}[{title}] ({len(items)}){Colors.RESET}")
        output.append(f"{color}{'─' * 50}{Colors.RESET}")

        for item in items:
            if key == "secrets":
                # Show masked value and type
                display = item.get("masked", item.get("value", ""))
                secret_type = item.get("type", "Unknown")
                source = item.get("source", "")
                if args.show_source and source:
                    output.append(f"  {Colors.RED}{display}{Colors.RESET} [{secret_type}] {Colors.GRAY}← {source}{Colors.RESET}")
                else:
                    output.append(f"  {Colors.RED}{display}{Colors.RESET} [{secret_type}]")
            else:
                value = item.get("value", "")
                source = item.get("source", "")
                if args.show_source and source:
                    output.append(f"  {value} {Colors.GRAY}← {source}{Colors.RESET}")
                else:
                    output.append(f"  {value}")

    return "\n".join(output)


def format_json_output(results: Dict[str, List], args) -> str:
    """Format results as JSON."""
    # Filter based on args
    if args.endpoints_only:
        results = {"endpoints": results.get("endpoints", [])}
    elif args.urls_only:
        results = {"urls": results.get("urls", [])}
    elif args.secrets_only:
        results = {"secrets": results.get("secrets", [])}
    elif args.emails_only:
        results = {"emails": results.get("emails", [])}
    elif args.files_only:
        results = {"files": results.get("files", [])}

    # Simple output mode - just values
    if args.simple:
        simple = {}
        for key, items in results.items():
            if key == "secrets":
                simple[key] = [item.get("value") for item in items]
            else:
                simple[key] = [item.get("value") for item in items]
        return json.dumps(simple, indent=2)

    return json.dumps(results, indent=2)


def format_csv_output(results: Dict[str, List], args) -> str:
    """Format results as CSV."""
    lines = ["category,value,source,type"]

    for key, items in results.items():
        # Filter based on args
        if args.endpoints_only and key != "endpoints":
            continue
        if args.urls_only and key != "urls":
            continue
        if args.secrets_only and key != "secrets":
            continue
        if args.emails_only and key != "emails":
            continue
        if args.files_only and key != "files":
            continue

        for item in items:
            value = item.get("value", "").replace('"', '""')
            source = item.get("source", "").replace('"', '""')
            item_type = item.get("type", "")
            lines.append(f'{key},"{value}","{source}","{item_type}"')

    return "\n".join(lines)


def format_plain_output(results: Dict[str, List], args) -> str:
    """Format results as plain text (one value per line)."""
    lines = []

    for key, items in results.items():
        # Filter based on args
        if args.endpoints_only and key != "endpoints":
            continue
        if args.urls_only and key != "urls":
            continue
        if args.secrets_only and key != "secrets":
            continue
        if args.emails_only and key != "emails":
            continue
        if args.files_only and key != "files":
            continue

        for item in items:
            lines.append(item.get("value", ""))

    return "\n".join(lines)


def merge_results(all_results: List[Dict]) -> Dict[str, List]:
    """Merge multiple result sets."""
    merged = {
        "endpoints": [],
        "urls": [],
        "secrets": [],
        "emails": [],
        "files": [],
    }

    for results in all_results:
        for key in merged:
            merged[key].extend(results.get(key, []))

    return merged


def print_summary(results: Dict[str, List]):
    """Print summary of findings."""
    total = sum(len(v) for v in results.values())
    e = len(results.get("endpoints", []))
    u = len(results.get("urls", []))
    s = len(results.get("secrets", []))
    m = len(results.get("emails", []))
    f = len(results.get("files", []))

    print(f"\n{Colors.BOLD}Summary:{Colors.RESET} {total} findings")
    print(f"  {Colors.GREEN}Endpoints:{Colors.RESET} {e}")
    print(f"  {Colors.BLUE}URLs:{Colors.RESET} {u}")
    print(f"  {Colors.RED}Secrets:{Colors.RESET} {s}")
    print(f"  {Colors.MAGENTA}Emails:{Colors.RESET} {m}")
    print(f"  {Colors.YELLOW}Files:{Colors.RESET} {f}")


def main():
    parser = argparse.ArgumentParser(
        description="JS Analyzer - Extract endpoints, secrets, and more from JavaScript files",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s app.js                      Analyze single file
  %(prog)s *.js                        Analyze multiple files
  %(prog)s -u https://site.com/app.js  Analyze from URL
  %(prog)s -u urls.txt                 Analyze URLs from file
  cat app.js | %(prog)s -              Read JS content from stdin
  %(prog)s app.js -o json              Output as JSON
  %(prog)s app.js --secrets-only       Only extract secrets
  %(prog)s app.js -o plain | sort -u   Get unique values

Pentest pipeline with katana/gau:
  katana -u target.com -jc | %(prog)s --stdin-urls -E -o plain
  gau target.com | %(prog)s --stdin-urls -o json -f results.json
  cat js_urls.txt | %(prog)s --stdin-urls -c 20 -S
        """
    )

    # Input options
    parser.add_argument(
        "files",
        nargs="*",
        help="JavaScript files to analyze (use - for stdin)"
    )
    parser.add_argument(
        "-u", "--url",
        action="append",
        dest="urls",
        help="URL to fetch and analyze (can be repeated or file with URLs)"
    )

    # Output options
    parser.add_argument(
        "-o", "--output",
        choices=["text", "json", "csv", "plain"],
        default="text",
        help="Output format (default: text)"
    )
    parser.add_argument(
        "-f", "--file",
        dest="output_file",
        help="Write output to file"
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output"
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Don't print banner"
    )
    parser.add_argument(
        "-s", "--show-source",
        action="store_true",
        help="Show source file for each finding"
    )
    parser.add_argument(
        "--simple",
        action="store_true",
        help="Simple output (values only in JSON)"
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Quiet mode - only output results"
    )

    # Filter options
    filter_group = parser.add_mutually_exclusive_group()
    filter_group.add_argument(
        "--endpoints-only", "-E",
        action="store_true",
        help="Only extract endpoints"
    )
    filter_group.add_argument(
        "--urls-only", "-U",
        action="store_true",
        help="Only extract URLs"
    )
    filter_group.add_argument(
        "--secrets-only", "-S",
        action="store_true",
        help="Only extract secrets"
    )
    filter_group.add_argument(
        "--emails-only", "-M",
        action="store_true",
        help="Only extract emails"
    )
    filter_group.add_argument(
        "--files-only", "-F",
        action="store_true",
        help="Only extract file references"
    )

    # Other options
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="URL fetch timeout in seconds (default: 30)"
    )
    parser.add_argument(
        "-c", "--concurrency",
        type=int,
        default=10,
        help="Number of concurrent URL fetches (default: 10)"
    )
    parser.add_argument(
        "--stdin-urls",
        action="store_true",
        help="Read URLs from stdin (for piping from katana, gau, etc.)"
    )
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"%(prog)s {__version__}"
    )

    args = parser.parse_args()

    # Disable colors if needed
    if args.no_color or not sys.stdout.isatty() or args.output != "text":
        Colors.disable()

    # Print banner
    if not args.no_banner and not args.quiet and args.output == "text":
        print_banner()

    # Collect inputs
    inputs = []
    urls_to_fetch = []

    # Handle --stdin-urls (read URLs from stdin, e.g., from katana pipe)
    if args.stdin_urls:
        if not args.quiet:
            print(f"{Colors.GRAY}[*] Reading URLs from stdin...{Colors.RESET}", file=sys.stderr)
        for line in sys.stdin:
            url = line.strip()
            if url and url.startswith('http'):
                # Filter for JS files if needed
                if url.endswith('.js') or '.js?' in url or '/js/' in url or 'javascript' in url.lower():
                    urls_to_fetch.append(url)
                elif not any(url.endswith(ext) for ext in ['.css', '.png', '.jpg', '.gif', '.svg', '.woff', '.ico', '.map']):
                    # Also try non-obvious URLs that might be JS
                    urls_to_fetch.append(url)

        if urls_to_fetch:
            if not args.quiet:
                print(f"{Colors.GRAY}[*] Found {len(urls_to_fetch)} URLs to analyze{Colors.RESET}", file=sys.stderr)
            fetched = fetch_urls_parallel(urls_to_fetch, args.concurrency, args.timeout, args.quiet)
            inputs.extend(fetched)
    else:
        # Handle files
        for pattern in args.files or []:
            if pattern == "-":
                # Read JS content from stdin
                content = sys.stdin.read()
                inputs.append(("stdin", content))
            else:
                # Expand glob patterns
                matches = glob.glob(pattern)
                if not matches:
                    print(f"{Colors.YELLOW}[!] No files match: {pattern}{Colors.RESET}", file=sys.stderr)
                    continue
                for path in matches:
                    if os.path.isfile(path):
                        content = read_file(path)
                        if content:
                            inputs.append((os.path.basename(path), content))

    # Handle URLs from -u flag
    for url_input in args.urls or []:
        # Check if it's a file with URLs
        if os.path.isfile(url_input):
            with open(url_input, 'r') as f:
                for line in f:
                    url = line.strip()
                    if url and not url.startswith('#') and url.startswith('http'):
                        urls_to_fetch.append(url)
        else:
            # Single URL
            urls_to_fetch.append(url_input)

    # Fetch all URLs in parallel
    if urls_to_fetch and not args.stdin_urls:
        if not args.quiet:
            print(f"{Colors.GRAY}[*] Fetching {len(urls_to_fetch)} URLs...{Colors.RESET}", file=sys.stderr)
        fetched = fetch_urls_parallel(urls_to_fetch, args.concurrency, args.timeout, args.quiet)
        inputs.extend(fetched)

    # Check if we have inputs
    if not inputs:
        parser.print_help()
        print(f"\n{Colors.RED}[!] No input provided{Colors.RESET}", file=sys.stderr)
        sys.exit(1)

    # Analyze
    engine = JSAnalyzerEngine()
    all_results = []

    for source, content in inputs:
        if not args.quiet and args.output == "text":
            print(f"{Colors.GRAY}[*] Analyzing: {source}{Colors.RESET}", file=sys.stderr)
        results = engine.analyze(content, source)
        all_results.append(results)

    # Merge results
    merged = merge_results(all_results)

    # Format output
    if args.output == "json":
        output = format_json_output(merged, args)
    elif args.output == "csv":
        output = format_csv_output(merged, args)
    elif args.output == "plain":
        output = format_plain_output(merged, args)
    else:
        output = format_text_output(merged, args)

    # Write output
    if args.output_file:
        with open(args.output_file, 'w') as f:
            f.write(output)
        if not args.quiet:
            print(f"{Colors.GREEN}[+] Results written to: {args.output_file}{Colors.RESET}")
    else:
        print(output)

    # Print summary for text output
    if args.output == "text" and not args.quiet:
        print_summary(merged)


if __name__ == "__main__":
    main()
