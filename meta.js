// meta.js
//
// Este arquivo substitui scripts inline de metadados em todas as páginas. Ele atualiza
// dinamicamente a URL canônica e os metadados Open Graph (og:url) com a
// URL atual da página assim que o DOM estiver carregado. Além disso,
// preenche qualquer campo de URL de organização (Schema.org) identificado
// pelos IDs prefixados com "orgUrl" com a origem do site. Ao mover esta
// lógica para um arquivo externo, podemos aplicar uma CSP sem
// 'unsafe-inline'.

document.addEventListener('DOMContentLoaded', () => {
  try {
    // Atualiza og:url e o link canônico com a URL atual
    const currentUrl = window.location.href;
    const ogUrl = document.querySelector('meta[property="og:url"]');
    if (ogUrl) {
      ogUrl.setAttribute('content', currentUrl);
    }
    const canonicalLink = document.getElementById('canonicalLink');
    if (canonicalLink) {
      canonicalLink.setAttribute('href', currentUrl);
    }
    // Define o URL da organização (Schema.org) para a origem do site
    // para todos os meta tags com IDs iniciados em "orgUrl". O uso do
    // seletor [id^=orgUrl] abrange orgUrl, orgUrlContato, orgUrlForum, etc.
    const orgMetas = document.querySelectorAll('meta[id^="orgUrl"]');
    orgMetas.forEach((meta) => {
      meta.setAttribute('content', window.location.origin + '/');
    });
  } catch (err) {
    // Erros são registrados no console para facilitar o diagnóstico em
    // desenvolvimento, mas não interrompem a aplicação.
    console.error('Erro ao atualizar metadados dinâmicos:', err);
  }
});