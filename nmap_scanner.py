#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Script de varredura e geração de relatório com nmap
Realiza scans de rede e gera relatórios em HTML e TXT
"""

import nmap
import argparse
from datetime import datetime
import os

class NmapScanner:
    def __init__(self, target, arguments='-sV'):
        """Inicializa o scanner nmap"""
        self.nm = nmap.PortScanner(nmap_search_path=(r"C:\Program Files (x86)\Nmap\nmap.exe",))
        self.target = target
        self.arguments = arguments
        self.results = None
        
    def scan(self):
        """Executa o scan nmap"""
        print(f"[*] Iniciando scan em {self.target}...")
        try:
            self.nm.scan(self.target, arguments=self.arguments)
            self.results = self.nm
            print(f"[+] Scan concluído em {self.target}")
            return True
        except nmap.PortScannerError as e:
            print(f"[-] Erro ao realizar scan: {e}")
            return False
    
    def get_results(self):
        """Retorna os resultados do scan"""
        return self.results
    
    def generate_txt_report(self, output_file):
        """Gera relatório em formato TXT"""
        if not self.results:
            print("[-] Nenhum resultado disponível")
            return
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("=" * 60 + "\n")
            f.write(f"RELATÓRIO DE VARREDURA NMAP\n")
            f.write(f"Data: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 60 + "\n\n")
            
            for host in self.nm.all_hosts():
                f.write(f"Host: {host}\n")
                f.write(f"Status: {self.nm[host].state()}\n")
                
                for proto in self.nm[host].all_protocols():
                    f.write(f"\nProtocolo: {proto}\n")
                    ports = self.nm[host][proto].keys()
                    
                    for port in sorted(ports):
                        state = self.nm[host][proto][port]['state']
                        name = self.nm[host][proto][port].get('name', 'N/A')
                        product = self.nm[host][proto][port].get('product', 'N/A')
                        version = self.nm[host][proto][port].get('version', 'N/A')
                        
                        f.write(f"  Porta: {port}/{proto} | ")
                        f.write(f"Estado: {state} | ")
                        f.write(f"Serviço: {name} | ")
                        f.write(f"Produto: {product} {version}\n")
            
            f.write("\n" + "=" * 60 + "\n")
        
        print(f"[+] Relatório TXT gerado: {output_file}")
    
    def generate_html_report(self, output_file):
        """Gera relatório em formato HTML"""
        if not self.results:
            print("[-] Nenhum resultado disponível")
            return
        
        html_content = """
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Relatório de Varredura Nmap</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            margin: 20px;
            background-color: #f5f5f5;
        }
        h1 {
            color: #333;
            border-bottom: 3px solid #007bff;
            padding-bottom: 10px;
        }
        h2 {
            color: #007bff;
            margin-top: 20px;
        }
        .header {
            background-color: #007bff;
            color: white;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 10px;
            background-color: white;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        th, td {
            border: 1px solid #ddd;
            padding: 12px;
            text-align: left;
        }
        th {
            background-color: #007bff;
            color: white;
        }
        tr:nth-child(even) {
            background-color: #f9f9f9;
        }
        .open {
            color: #28a745;
            font-weight: bold;
        }
        .closed {
            color: #dc3545;
        }
        .filtered {
            color: #ffc107;
        }
    </style>
</head>
<body>
    <h1>Relatório de Varredura Nmap</h1>
    <div class="header">
        <p><strong>Data da Varredura:</strong> """ + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + """</p>
        <p><strong>Alvo:</strong> """ + self.target + """</p>
    </div>
"""
        
        for host in self.nm.all_hosts():
            html_content += f"<h2>Host: {host} ({self.nm[host].state()})</h2>\n"
            html_content += '<table><thead><tr><th>Porta</th><th>Protocolo</th><th>Estado</th><th>Serviço</th><th>Produto</th><th>Versão</th></tr></thead><tbody>\n'
            
            for proto in self.nm[host].all_protocols():
                ports = self.nm[host][proto].keys()
                
                for port in sorted(ports):
                    state = self.nm[host][proto][port]['state']
                    name = self.nm[host][proto][port].get('name', 'N/A')
                    product = self.nm[host][proto][port].get('product', 'N/A')
                    version = self.nm[host][proto][port].get('version', 'N/A')
                    
                    state_class = state.lower().replace(' ', '_')
                    html_content += f'<tr><td>{port}</td><td>{proto}</td><td class="{state_class}">{state}</td><td>{name}</td><td>{product}</td><td>{version}</td></tr>\n'
            
            html_content += '</tbody></table>\n'
        
        html_content += """
</body>
</html>
"""
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"[+] Relatório HTML gerado: {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description='Script de varredura e geração de relatório com nmap',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemplos:
  python nmap.py -t 192.168.1.1
  python nmap.py -t 192.168.1.0/24 -a "-sV -p 1-65535"
  python nmap.py -t example.com -f relatório
        """
    )
    
    parser.add_argument('-t', '--target', required=True, help='Alvo da varredura (IP ou hostname)')
    parser.add_argument('-a', '--arguments', default='-sV', help='Argumentos do nmap (padrão: -sV)')
    parser.add_argument('-f', '--filename', default='relatorio', help='Nome base dos arquivos de saída')
    
    args = parser.parse_args(['-t', '192.168.0.23', '-a', '-sV -p 1-1000', '-f', 'meu_relatorio'])
    
    # Criar scanner
    scanner = NmapScanner(args.target, args.arguments)
    
    # Executar scan
    if scanner.scan():
        # Gerar relatórios
        txt_file = f"{args.filename}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        html_file = f"{args.filename}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        
        scanner.generate_txt_report(txt_file)
        scanner.generate_html_report(html_file)
        
        print(f"\n[+] Varredura concluída com sucesso!")
    else:
        print("\n[-] Falha na varredura")


if __name__ == '__main__':
    main()
