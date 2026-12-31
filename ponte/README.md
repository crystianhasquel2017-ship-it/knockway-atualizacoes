# Ponte do Knockway

Junta dois aparelhos com o Knockway que não estão na mesma rede. É um Cloudflare Worker com Durable Objects e cabe no plano gratuito.

[![Publicar na Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/crystianhasquel2017-ship-it/knockway-atualizacoes/tree/main/ponte)

Depois de publicar, abra o endereço que a Cloudflare mostrar (termina em `workers.dev`). Se aparecer "A ponte do Knockway está funcionando", está pronta.

## O que ela vê

- **Vê, enquanto acontece:** o IP de quem se conecta, os endereços de 8 números envolvidos, o horário e a quantidade de dados.
- **Não vê:** a tela, o que é digitado, os arquivos, o som, a senha nem o nome dos aparelhos. Isso passa cifrado de um aparelho ao outro.
- **Guarda:** por endereço, a chave pública de quem espera pedidos nele e quando ela foi vista. Por rede, um resumo do IP com a contagem de tentativas, apagado depois de um dia. Não grava registros de uso.

Ela não decide quem entra. Quem aceita o pedido é a pessoa no outro aparelho, ou a senha definida lá.

## Mexer no código

`npm install`, `npm test` (roda tudo localmente) e `npm run deploy`. O protocolo é o 1: mudanças incompatíveis precisam de `/v2`, sem retirar `/v1`.
