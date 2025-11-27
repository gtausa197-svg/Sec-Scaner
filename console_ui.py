"""
Console UI module for beautiful terminal output.
Provides ASCII banner, colored output, tables, and progress indicators.
"""

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeRemainingColumn
from rich.live import Live
from rich.layout import Layout
from rich import box
from typing import List, Dict, Any
try:
    import pyfiglet
except ImportError:
    pyfiglet = None
from config import get_config


class ConsoleUI:
    """Beautiful console UI manager."""
    
    def __init__(self):
        """Initialize console UI."""
        self.config = get_config()
        self.console = Console()
        self.use_colors = self.config.console_colors_enabled
    
    def print_banner(self):
        """Print ASCII art banner."""
        if not self.config.show_banner:
            return
        
        # Create ASCII art
        if pyfiglet:
            banner_text = pyfiglet.figlet_format("SecScanner", font="slant")
        else:
            banner_text = """
   ____            ____                                 
  / ___|  ___  ___/ ___|  ___ __ _ _ __  _ __   ___ _ __ 
  \\___ \\ / _ \\/ __\\___ \\ / __/ _` | '_ \\| '_ \\ / _ \\ '__|
   ___) |  __/ (___) | | (_| (_| | | | | | | |  __/ |   
  |____/ \\___|\\___\\____/  \\___\\__,_|_| |_|_| |_|\\___|_|   
            """
        
        banner = f"""[bold cyan]{banner_text}[/bold cyan]
[bold white]Advanced Security Scanner[/bold white]
[dim]Port Scanning • SSL/TLS Analysis • Network Discovery • Web Security • Subdomain Enumeration[/dim]

[yellow]⚠️  For authorized security testing only[/yellow]
"""
        
        self.console.print(Panel(banner, border_style="cyan", box=box.DOUBLE))
        self.console.print()
    
    def print_section(self, title: str, style: str = "bold blue"):
        """
        Print section header.
        
        Args:
            title: Section title
            style: Text style
        """
        self.console.print(f"\n[{style}]{'='*60}[/{style}]")
        self.console.print(f"[{style}]{title}[/{style}]")
        self.console.print(f"[{style}]{'='*60}[/{style}]\n")
    
    def success(self, message: str):
        """Print success message."""
        self.console.print(f"[green]✓[/green] {message}")
    
    def error(self, message: str):
        """Print error message."""
        self.console.print(f"[red]✗[/red] {message}")
    
    def warning(self, message: str):
        """Print warning message."""
        self.console.print(f"[yellow]⚠[/yellow] {message}")
    
    def info(self, message: str):
        """Print info message."""
        self.console.print(f"[blue]ℹ[/blue] {message}")
    
    def result(self, message: str):
        """Print result message."""
        self.console.print(f"[cyan]→[/cyan] {message}")
    
    def print_table(self, title: str, columns: List[str], rows: List[List[Any]], 
                   show_lines: bool = True):
        """
        Print formatted table.
        
        Args:
            title: Table title
            columns: Column headers
            rows: Table rows
            show_lines: Show row lines
        """
        table = Table(
            title=title,
            show_header=True,
            header_style="bold cyan",
            border_style="blue",
            box=box.ROUNDED if show_lines else box.SIMPLE,
            show_lines=show_lines
        )
        
        for column in columns:
            table.add_column(column)
        
        for row in rows:
            table.add_row(*[str(cell) for cell in row])
        
        self.console.print(table)
        self.console.print()
    
    def print_subdomain_results(self, subdomains: List[Dict[str, Any]]):
        """
        Print subdomain enumeration results.
        
        Args:
            subdomains: List of subdomain dictionaries
        """
        if not subdomains:
            self.warning("No subdomains found")
            return
        
        self.print_section(f"Found {len(subdomains)} Subdomains", "bold green")
        
        table = Table(
            show_header=True,
            header_style="bold cyan",
            border_style="blue",
            box=box.ROUNDED
        )
        
        table.add_column("#", style="dim", width=6)
        table.add_column("Subdomain", style="green")
        table.add_column("IP Address", style="yellow")
        table.add_column("Source", style="cyan")
        table.add_column("Status", style="magenta")
        
        for idx, subdomain in enumerate(subdomains, 1):
            table.add_row(
                str(idx),
                subdomain.get('domain', 'N/A'),
                subdomain.get('ip', 'N/A'),
                subdomain.get('source', 'N/A'),
                '✓ Active' if subdomain.get('alive', False) else '○ Unknown'
            )
        
        self.console.print(table)
        self.console.print()
    
    def print_directory_results(self, directories: List[Dict[str, Any]]):
        """
        Print directory scanning results.
        
        Args:
            directories: List of directory dictionaries
        """
        if not directories:
            self.warning("No directories found")
            return
        
        self.print_section(f"Found {len(directories)} Paths", "bold green")
        
        table = Table(
            show_header=True,
            header_style="bold cyan",
            border_style="blue",
            box=box.ROUNDED
        )
        
        table.add_column("#", style="dim", width=6)
        table.add_column("URL", style="green")
        table.add_column("Status", style="yellow", justify="center")
        table.add_column("Size", style="cyan", justify="right")
        table.add_column("Title", style="magenta")
        
        for idx, directory in enumerate(directories, 1):
            status_code = directory.get('status_code', 0)
            status_style = self._get_status_color(status_code)
            
            table.add_row(
                str(idx),
                directory.get('url', 'N/A'),
                f"[{status_style}]{status_code}[/{status_style}]",
                directory.get('size', 'N/A'),
                directory.get('title', 'N/A')[:50]
            )
        
        self.console.print(table)
        self.console.print()
    
    def _get_status_color(self, status_code: int) -> str:
        """Get color for HTTP status code."""
        if 200 <= status_code < 300:
            return "green"
        elif 300 <= status_code < 400:
            return "yellow"
        elif 400 <= status_code < 500:
            return "red"
        elif 500 <= status_code < 600:
            return "magenta"
        else:
            return "white"
    
    def print_statistics(self, stats: Dict[str, Any]):
        """
        Print scan statistics.
        
        Args:
            stats: Statistics dictionary
        """
        self.print_section("Scan Statistics", "bold yellow")
        
        table = Table(
            show_header=False,
            border_style="yellow",
            box=box.SIMPLE
        )
        
        table.add_column("Metric", style="bold cyan")
        table.add_column("Value", style="green")
        
        for key, value in stats.items():
            table.add_row(key, str(value))
        
        self.console.print(table)
        self.console.print()
    
    def create_progress(self, description: str = "Processing...") -> Progress:
        """
        Create progress bar.
        
        Args:
            description: Progress description
            
        Returns:
            Progress instance
        """
        return Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TimeRemainingColumn(),
            console=self.console
        )
    
    def print_summary(self, title: str, data: Dict[str, Any]):
        """
        Print summary panel.
        
        Args:
            title: Summary title
            data: Summary data
        """
        content = "\n".join([f"[cyan]{k}:[/cyan] [green]{v}[/green]" for k, v in data.items()])
        
        panel = Panel(
            content,
            title=f"[bold yellow]{title}[/bold yellow]",
            border_style="yellow",
            box=box.ROUNDED
        )
        
        self.console.print(panel)
        self.console.print()
    
    def print_port_results(self, ports: List[Dict[str, Any]]):
        """
        Print port scan results.
        
        Args:
            ports: List of port dictionaries
        """
        if not ports:
            self.warning("No open ports found")
            return
        
        self.print_section(f"Found {len(ports)} Open Ports", "bold green")
        
        table = Table(
            show_header=True,
            header_style="bold cyan",
            border_style="blue",
            box=box.ROUNDED
        )
        
        table.add_column("Port", style="yellow", justify="right")
        table.add_column("Protocol", style="cyan")
        table.add_column("State", style="green")
        table.add_column("Service", style="magenta")
        table.add_column("Banner", style="dim")
        
        for port in ports:
            banner = port.get('banner', '')[:50] if port.get('banner') else 'N/A'
            table.add_row(
                str(port['port']),
                port['protocol'].upper(),
                f"[green]{port['state']}[/green]",
                port.get('service', 'unknown'),
                banner
            )
        
        self.console.print(table)
        self.console.print()
    
    def print_ssl_results(self, ssl_results: List[Dict[str, Any]]):
        """
        Print SSL/TLS scan results.
        
        Args:
            ssl_results: List of SSL result dictionaries
        """
        if not ssl_results:
            self.warning("No SSL certificates found")
            return
        
        for result in ssl_results:
            self.print_section(f"SSL/TLS Certificate - {result['host']}", "bold green")
            
            if result.get('certificate'):
                cert = result['certificate']
                
                # Certificate info table
                table = Table(
                    show_header=False,
                    border_style="cyan",
                    box=box.SIMPLE
                )
                table.add_column("Property", style="bold cyan")
                table.add_column("Value", style="green")
                
                table.add_row("Subject CN", cert.get('subject_cn', 'N/A'))
                table.add_row("Issuer CN", cert.get('issuer_cn', 'N/A'))
                table.add_row("Valid From", cert.get('valid_from', 'N/A')[:10])
                table.add_row("Valid To", cert.get('valid_to', 'N/A')[:10])
                
                # Validity status with color
                if cert.get('is_expired'):
                    validity = "[red]EXPIRED[/red]"
                elif cert.get('days_until_expiry', 0) < 30:
                    validity = f"[yellow]Expiring Soon ({cert['days_until_expiry']} days)[/yellow]"
                else:
                    validity = f"[green]Valid ({cert['days_until_expiry']} days)[/green]"
                table.add_row("Status", validity)
                
                table.add_row("Key Size", f"{cert.get('public_key_bits', 'N/A')} bits")
                
                self.console.print(table)
                
            # Cipher info
            if result.get('cipher_info'):
                cipher = result['cipher_info']
                self.info(f"TLS Version: {cipher.get('tls_version', 'N/A')}")
                self.info(f"Cipher Suite: {cipher.get('cipher_suite', 'N/A')}")
            
            # Vulnerabilities
            if result.get('vulnerabilities'):
                self.console.print("\n[bold red]Vulnerabilities:[/bold red]")
                for vuln in result['vulnerabilities']:
                    self.warning(vuln)
            else:
                self.success("No vulnerabilities detected")
            
            self.console.print()
    
    def print_network_results(self, hosts: List[Dict[str, Any]]):
        """
        Print network scan results.
        
        Args:
            hosts: List of host dictionaries
        """
        if not hosts:
            self.warning("No hosts found")
            return
        
        self.print_section(f"Found {len(hosts)} Alive Hosts", "bold green")
        
        table = Table(
            show_header=True,
            header_style="bold cyan",
            border_style="blue",
            box=box.ROUNDED
        )
        
        table.add_column("IP Address", style="yellow")
        table.add_column("Hostname", style="green")
        table.add_column("MAC Address", style="cyan")
        table.add_column("Response Time", style="magenta", justify="right")
        table.add_column("Open Ports", style="red", justify="center")
        
        for host in hosts:
            table.add_row(
                host['ip'],
                host.get('hostname', 'Unknown'),
                host.get('mac_address', 'N/A'),
                f"{host.get('response_time', 0):.1f} ms" if host.get('response_time') else 'N/A',
                str(host.get('open_ports', 0))
            )
        
        self.console.print(table)
        self.console.print()
    
    def print_technology_results(self, technologies: List[Dict[str, Any]]):
        """
        Print detected technologies.
        
        Args:
            technologies: List of technology dictionaries
        """
        if not technologies:
            self.warning("No technologies detected")
            return
        
        self.print_section(f"Detected {len(technologies)} Technologies", "bold green")
        
        # Group by category
        by_category = {}
        for tech in technologies:
            category = tech.get('category', 'unknown')
            if category not in by_category:
                by_category[category] = []
            by_category[category].append(tech['technology'])
        
        table = Table(
            show_header=True,
            header_style="bold cyan",
            border_style="blue",
            box=box.ROUNDED
        )
        
        table.add_column("Category", style="cyan")
        table.add_column("Technologies", style="green")
        
        for category, techs in by_category.items():
            table.add_row(
                category.capitalize(),
                ', '.join(techs)
            )
        
        self.console.print(table)
        self.console.print()
    
    def print_comprehensive_summary(self, results: Dict[str, List]):
        """
        Print comprehensive scan summary.
        
        Args:
            results: Dictionary of all scan results
        """
        self.print_section("Comprehensive Scan Summary", "bold magenta")
        
        summary_data = {
            "Open Ports": len(results.get('ports', [])),
            "SSL Certificates": len(results.get('ssl', [])),
            "Subdomains": len(results.get('subdomains', [])),
            "Technologies": len(results.get('technologies', [])),
            "Web Paths": len(results.get('directories', []))
        }
        
        self.print_summary("Scan Results", summary_data)
        
        # Show some details for each category
        if results.get('ports'):
            self.print_port_results(results['ports'][:10])  # Show top 10
        
        if results.get('ssl'):
            self.print_ssl_results(results['ssl'][:1])  # Show first cert
        
        if results.get('technologies'):
            self.print_technology_results(results['technologies'])


# Global console UI instance
_console_ui = None

def get_console_ui() -> ConsoleUI:
    """
    Get or create global console UI instance.
    
    Returns:
        ConsoleUI instance
    """
    global _console_ui
    if _console_ui is None:
        _console_ui = ConsoleUI()
    return _console_ui
