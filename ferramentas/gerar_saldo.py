#!/usr/bin/env python3
"""Gera saldo.html (Saldo da Pastoral, aberto no GitHub) a partir dos extratos de Cantinas e Saldos.

Uso: python3 ferramentas/gerar_saldo.py <extratos.jsonl> [saida.html]
  extratos.jsonl = saída de db_list (coleção "extratos" do artefato Cantinas e Saldos):
  uma linha por documento, com "id" (= SHA-256 do código da pastoral) e "data" (o extrato).
Cada extrato é cifrado com AES-GCM; a chave sai de PBKDF2(SHA-256 do código). O código nunca fica no arquivo.
(20/12/2026)
"""
import base64, json, os, sys, datetime
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

SAL = b"saldo-sb-2026"; ITER = 200000; WA = "5521995736975"
AQUI = os.path.dirname(os.path.abspath(__file__))

def chave(id_hex):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=SAL, iterations=ITER).derive(id_hex.encode())

def ler(caminho):
    docs = []
    for l in open(caminho, encoding="utf-8"):
        l = l.strip()
        if not l.startswith("{"): continue
        try: o = json.loads(l)
        except ValueError: continue
        if isinstance(o.get("data"), dict) and len(str(o.get("id", ""))) == 64: docs.append(o)
    return docs

def main():
    docs = ler(sys.argv[1])
    saida = sys.argv[2] if len(sys.argv) > 2 else os.path.join(AQUI, "..", "saldo.html")
    itens = []
    for o in docs:
        iv = os.urandom(12)
        ct = AESGCM(chave(o["id"])).encrypt(iv, json.dumps(o["data"], ensure_ascii=False).encode(), None)
        itens.append({"iv": base64.b64encode(iv).decode(), "ct": base64.b64encode(ct).decode()})
    itens.sort(key=lambda x: x["ct"])  # ordem sem relação com as pastorais
    datas = [o["data"].get("atualizadoEm", "") for o in docs]
    gerado = max([d for d in datas if d] or [datetime.date.today().isoformat()])
    t = open(os.path.join(AQUI, "saldo_modelo.html"), encoding="utf-8").read()
    t = t.replace("__DADOS__", json.dumps(itens)).replace("__GERADO__", gerado).replace("__WA__", json.dumps(WA))
    open(saida, "w", encoding="utf-8").write(t)
    print(f"{len(itens)} extratos em {saida} (atualizado em {gerado})")

if __name__ == "__main__":
    main()
