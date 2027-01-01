"""Uso: python gerar_login.py dashboard.html [usuario]
Gera dashboard_com_login.html com o conteúdo criptografado (AES-256-GCM).
Requer: pip install cryptography"""
import sys, os, base64, getpass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

PAGE = r'''<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CYBER Telecom · Acesso</title>
<link href="https://fonts.googleapis.com/css2?family=Bebas+Neue&family=Outfit:wght@400;600&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{min-height:100vh;display:grid;place-items:center;padding:24px;background:#080b0f;color:#c9d4e0;font:15px 'Outfit',sans-serif}
form{width:100%;max-width:340px;background:#0d1117;border:1px solid #243447;border-top:3px solid #22d3ee;border-radius:8px;padding:28px}
h1{font:34px 'Bebas Neue',sans-serif;letter-spacing:2px}
p{color:#8fa3b8;margin-bottom:12px}
label{display:block;margin:14px 0 6px}
input,button{width:100%;padding:11px 12px;border-radius:6px;font:inherit}
input{background:#131920;color:#fff;border:1px solid #2d4156}
input:focus,button:focus-visible{outline:2px solid #22d3ee;outline-offset:1px}
button{margin-top:20px;border:0;background:#22d3ee;color:#080b0f;font-weight:600;cursor:pointer}
button:disabled{opacity:.6}
#erro{color:#f43f5e;margin:12px 0 0;min-height:1.4em}
</style>
</head>
<body>
<form id="f">
<h1>CYBER Telecom</h1>
<p>Entre para ver o dashboard.</p>
<label for="u">Login</label><input id="u" autocomplete="username" autocapitalize="none" required autofocus>
<label for="s">Senha</label><input id="s" type="password" autocomplete="current-password" required>
<button id="b">Entrar</button>
<p id="erro" role="alert"></p>
</form>
<script>
(function(){
const SALT="__SALT__",IV="__IV__",DATA="__DATA__";
const bin=t=>Uint8Array.from(atob(t),c=>c.charCodeAt(0));
const $=id=>document.getElementById(id);
$('f').onsubmit=async e=>{
  e.preventDefault();
  if(!window.crypto||!crypto.subtle){$('erro').textContent='Abra o arquivo por HTTPS ou direto do computador.';return;}
  $('b').disabled=true;$('erro').textContent='';
  try{
    const txt=$('u').value.trim().toLowerCase()+'\n'+$('s').value;
    const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(txt),'PBKDF2',false,['deriveKey']);
    const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt:bin(SALT),iterations:600000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
    const html=new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:bin(IV)},key,bin(DATA)));
    document.open();document.write(html);document.close();
  }catch(err){
    $('erro').textContent='Login ou senha incorretos.';$('b').disabled=false;$('s').select();
  }
};
})();
</script>
</body>
</html>'''

SAIR = '<button onclick="location.reload()" style="position:fixed;right:14px;bottom:14px;z-index:9999;padding:8px 16px;border-radius:6px;border:1px solid #2d4156;background:#131920;color:#c9d4e0;cursor:pointer">Sair</button>'

def gerar(origem, usuario, senha, destino):
    html = open(origem, encoding="utf-8").read()
    i = html.rindex("</body>")
    html = html[:i] + SAIR + html[i:]
    salt, iv = os.urandom(16), os.urandom(12)
    key = PBKDF2HMAC(hashes.SHA256(), 32, salt, 600000).derive(f"{usuario.strip().lower()}\n{senha}".encode())
    data = AESGCM(key).encrypt(iv, html.encode(), None)
    b = lambda x: base64.b64encode(x).decode()
    open(destino, "w", encoding="utf-8").write(PAGE.replace("__SALT__", b(salt)).replace("__IV__", b(iv)).replace("__DATA__", b(data)))

if __name__ == "__main__":
    usuario = sys.argv[2] if len(sys.argv) > 2 else input("Login: ")
    senha = os.environ.get("SENHA") or getpass.getpass("Senha: ")
    gerar(sys.argv[1], usuario, senha, "dashboard_com_login.html")
    print("Gerado: dashboard_com_login.html")
