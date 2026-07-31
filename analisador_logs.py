import re
import statistics
from collections import Counter

ARQUIVO_LOG = "servidor.log"
ips_encontrados = []

print("🔍 Iniciando análise de logs de segurança...\n")

with open(ARQUIVO_LOG, "r") as arquivo:
    for linha in arquivo:
        ip_match = re.search(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', linha)
        if ip_match:
            ips_encontrados.append(ip_match.group())

contagem_ips = Counter(ips_encontrados)
total_requisicoes = list(contagem_ips.values())

media = statistics.mean(total_requisicoes)
desvio_padrao = statistics.stdev(total_requisicoes) if len(total_requisicoes) > 1 else 0

print(f"📊 RESUMO ESTATÍSTICO:")
print(f"-> Total de IPs Únicos: {len(contagem_ips)}")
print(f"-> Média de Requisições por IP: {media:.2f}")
print(f"-> Desvio Padrão: {desvio_padrao:.2f}")
print("-" * 40)

limite_alerta = media + (2 * desvio_padrao)

print("\n🚨 ALERTAS DE SEGURANÇA (ANOMALIAS ENCONTRADAS):")
anomalia_detectada = False

for ip, quantidade in contagem_ips.items():
    if quantidade > limite_alerta:
        print(f"[BLOQUEAR] IP Suspeito: {ip} | Requisições: {quantidade} (Limite normal: {limite_alerta:.1f})")
        anomalia_detectada = True

if not anomalia_detectada:
    print("✅ Nenhuma anomalia detectada no tráfego analisado.")

print("\nAnálise concluída com sucesso.")