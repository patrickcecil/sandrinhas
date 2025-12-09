/* =======================================================================
   QUEYTI • script.js (versão safe_v2)
   Este script combina o código original do catálogo e carrinho com
   melhorias de navegação e páginas adicionais (contato, cadastro e
   admin). A estrutura procura executar apenas o necessário em cada
   página, evitando erros quando elementos não estão presentes. Todas
   as novas variáveis e funções utilizam o prefixo `q2` quando
   apropriado.

   Principais recursos:
   - Catálogo com filtros, busca, ordenação e paginação (mantido do MVP)
   - Carrinho persistente (localStorage) com drawer e contador vivo
   - Modal de visualização rápida com trap de foco
   - Tema claro/escuro com toggle e persistência
   - Navegação por páginas: Home, Contato, Cadastro e Admin
   - Gerenciador de galeria (Admin) para adicionar/excluir/reordenar
     imagens com importação/exportação em JSON
   - Formulários de contato e cadastro com validação básica e
     persistência de demonstração

   Para configurar recursos opcionalmente, ajuste o objeto q2Settings.
   ======================================================================= */

// -------------------------- Configuração (feature flags) --------------------------
const q2Settings = {
  routing: true,         // habilita navegação multi‑página (contato, cadastro, admin)
  adminGallery: true,    // habilita página de galeria/admin
  darkModeToggle: true,  // mostra o botão de alternância de tema
  useBootstrap: true     // importa utilitários do Bootstrap via CDN (mantido para consistência)
};

// Número de telefone para onde os pedidos finalizados serão enviados via WhatsApp.
// Adapte para seu DDI e DDD, por exemplo "5592999999999" (código do Brasil + telefone). O front
// construirá um link wa.me com o resumo do pedido para facilitar a comunicação pós-checkout.
const Q2_WHATSAPP_NUMBER = '5592999999999';

/*
 * =====================================================================
 *  SAFE_V3 FLAGS
 *
 * O objeto v3Flags controla recursos da terceira versão do site. A
 * separação permite desativar facilmente módulos experimentais ou
 * funcionais específicos sem alterar outras partes do código. Todas
 * as chaves devem ser prefixadas com `v3` quando aplicável para
 * evitar colisões. Veja index.html/login.html para links que são
 * mostrados/ocultados com base nestas flags.
 */
const v3Flags = {
  useBootstrap: false,
  adminEnabled: true,
  galleryInlineControls: false, // se true, mostra controles de edição na home (somente admin)
  darkModeToggle: true
};

// E-mail do administrador usado para deduzir a role quando o backend não enviar
// explicitamente a propriedade `role`. Ajuste conforme sua configuração no servidor.
const ADMIN_EMAIL = 'admin@local';

/*
 * =====================================================================
 * CSRF Protection Helper
 *
 * Para prevenir ataques Cross-Site Request Forgery (CSRF), este bloco
 * intercepta todas as chamadas fetch no cliente e insere um cabeçalho
 * "X-CSRF-Token" contendo um token gerado pelo servidor. O token é
 * obtido através do endpoint /api/csrf-token na inicialização do script
 * e armazenado em uma variável interna. Todas as requisições POST/PUT/
 * PATCH/DELETE enviadas posteriormente incluirão automaticamente esse
 * cabeçalho, sem que seja necessário alterar cada chamada individual.
 */
(() => {
  const originalFetch = window.fetch.bind(window);
  let __csrfToken = null;
  // Monkey‑patch global fetch para incluir credenciais e token CSRF
  window.fetch = async function(input, init = {}) {
    // Inclui cookies em todas as requisições por padrão
    init.credentials = init.credentials || 'include';
    // Insere token CSRF em métodos mutáveis
    if (__csrfToken && init.method && !/^GET$/i.test(init.method)) {
      init.headers = init.headers || {};
      // Evita sobrescrever caso o chamador já tenha definido um token
      if (!('X-CSRF-Token' in init.headers) && !('x-csrf-token' in init.headers)) {
        init.headers['X-CSRF-Token'] = __csrfToken;
      }
    }
    return originalFetch(input, init);
  };
  // Obtém o token CSRF no carregamento do script.  O token é
  // armazenado em __csrfToken e persistirá durante toda a sessão.
  (async () => {
    try {
      const res = await originalFetch('/api/csrf-token', { credentials: 'include' });
      if (res.ok) {
        const data = await res.json();
        __csrfToken = data.csrfToken || null;
      }
    } catch (_err) {
      // falha silenciosa: se o servidor não fornecer token, as rotas
      // continuarão a funcionar (pode indicar ambiente sem CSRF)
    }
  })();
})();

// Função utilitária para sanitizar strings HTML. Substitui caracteres
// especiais por entidades para prevenir XSS ao renderizar conteúdo
// fornecido pelo usuário (ex.: títulos e mensagens do fórum).
function sanitizeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// ------------------------- Sessão e autenticação -------------------------
// As funções abaixo substituem o armazenamento em localStorage por
// verificações de sessão no servidor. As rotas da API retornam
// informações de autenticação para que o front‑end possa mostrar
// ou esconder links e páginas sem expor o estado do usuário no
// navegador. Cookies de sessão são HttpOnly e SameSite=Lax【165337217105095†L290-L299】.

/**
 * Consulta o endpoint /api/auth/me para verificar se existe uma
 * sessão válida e retorna um objeto com as propriedades
 * { authenticated: boolean, role: string }. Caso a chamada
 * falhe, assume que o usuário não está autenticado.
 * @returns {Promise<{authenticated: boolean, role: string|null}>}
 */
async function v3FetchAuthState() {
  try {
    const res = await fetch('/api/auth/me', { credentials: 'include' });
    if (!res.ok) return { authenticated: false, role: null };
    const data = await res.json();
    // Se o backend retornar o campo authenticated, usa-o. Caso contrário, considera
    // autenticado se houver id de usuário.
    const authenticated = typeof data.authenticated !== 'undefined' ? !!data.authenticated : !!data.id;
    // Trust the role supplied by the backend.  Do not infer roles on
    // the client based on e‑mail addresses.  If the backend does not
    // include a role property we treat it as null and rely on server
    // endpoints to enforce privileges.
    const role = data.role || null;
    return { authenticated, role, email: data.email || null, name: data.name || null };
  } catch (err) {
    return { authenticated: false, role: null, email: null, name: null };
  }
}

/**
 * Retorna true se o usuário estiver autenticado e possuir a role
 * 'admin'. Usa o endpoint /api/auth/me. Se houver erro, retorna false.
 * @returns {Promise<boolean>}
 */
async function v3IsAdminAsync() {
  const state = await v3FetchAuthState();
  return state.authenticated && state.role === 'admin';
}

/**
 * Retorna true se o usuário estiver autenticado (independentemente da role).
 * @returns {Promise<boolean>}
 */
async function v3IsAuthenticated() {
  const state = await v3FetchAuthState();
  return state.authenticated;
}

/*
 * Aplica visibilidade dos links de navegação conforme a sessão:
 * - Mostra ou esconde o link “Admin” (id="v3AdminLink") quando
 *   v3Flags.adminEnabled e role === 'admin'.
 * - Mostra/oculta o link “Login” (id="v3LoginLink") quando não há sessão
 *   de admin.
 * - Mostra o botão “Sair” (id="v3LogoutBtn") apenas quando admin
 *   estiver logado. O botão limpa a sessão e redireciona para home.
 */
async function v3ApplyNav() {
  const adminLink = document.getElementById('v3AdminLink');
  const loginLink = document.getElementById('v3LoginLink');
  const logoutBtn = document.getElementById('v3LogoutBtn');
  const profileLink = document.getElementById('v3ProfileLink');
  // Link de cadastro. Será ocultado quando usuário estiver autenticado
  const registerLink = document.getElementById('v3RegisterLink');
  // Ícone da conta (👤) no cabeçalho. Aponta para cadastro ou perfil conforme estado
  const accountLink = document.getElementById('q2AccountLink');
  const greeting = document.getElementById('v3Greeting');
  const state = await v3FetchAuthState();
  const isAdmin = state.authenticated && state.role === 'admin';
  if (adminLink) {
    adminLink.style.display = (v3Flags.adminEnabled && isAdmin) ? '' : 'none';
  }
  // Exibe link do Dashboard (relatório geral de vendas) para qualquer usuário autenticado
  const dashboardLink = document.getElementById('v3DashboardLink');
  if (dashboardLink) {
    // Mostra quando usuário está autenticado; oculta quando não logado
    dashboardLink.style.display = state.authenticated ? '' : 'none';
  }
  if (loginLink) {
    // mostra login apenas se não autenticado
    loginLink.style.display = state.authenticated ? 'none' : '';
  }
  if (profileLink) {
    profileLink.style.display = state.authenticated ? '' : 'none';
  }
  if (registerLink) {
    // exibe link de cadastro apenas quando não logado
    registerLink.style.display = state.authenticated ? 'none' : '';
  }
  if (accountLink) {
    // ajusta destino do ícone de conta conforme sessão
    accountLink.href = state.authenticated ? 'profile.html' : 'cadastro.html';
  }
  if (greeting) {
    if (state.authenticated) {
      greeting.style.display = '';
      greeting.textContent = `Olá, ${state.name || state.email || ''}`;
    } else {
      greeting.style.display = 'none';
    }
  }
  if (logoutBtn) {
    logoutBtn.style.display = state.authenticated ? '' : 'none';
    if (!logoutBtn.dataset.v3bound) {
      logoutBtn.addEventListener('click', async (e) => {
        e.preventDefault();
        try {
          await fetch('/api/auth/logout', { method: 'POST', credentials: 'include' });
        } catch (err) {
          // ignore network errors on logout
        }
        // The session cookie is cleared by the backend; no need to remove
        // any local token.  Redirect back to the home page.
        location.href = 'index.html';
      });
      logoutBtn.dataset.v3bound = 'true';
    }
  }
}

// Inicializa a página de login. Valida credenciais e salva a sessão
// como admin. Em caso de sucesso, redireciona para a página admin.
function v3InitLoginPage() {
  const loginForm = document.getElementById('v3LoginForm');
  if (!loginForm) return;
  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = document.getElementById('v3LoginEmail')?.value.trim();
    const password = document.getElementById('v3LoginPassword')?.value;
    if (!email || !password) {
      showToast('Preencha e‑mail e senha.', 'error');
      return;
    }
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password })
      });
      if (res.status === 429) {
        showToast('Muitas tentativas de login. Tente novamente mais tarde.', 'error');
        return;
      }
      if (!res.ok) {
        // Mensagem mais clara quando as credenciais são incorretas
        showToast('E‑mail ou senha incorretos.', 'error');
        return;
      }
      // Em caso de sucesso, armazena o token retornado e redireciona
      let data;
      try {
        data = await res.json();
        // Note: the API returns a JWT-like token for legacy compatibility,
        // but we no longer store it in localStorage.  Session management
        // is handled entirely by the HttpOnly cookie set by the server.
      } catch (_) {
        data = {};
      }
      // Redireciona com base na role retornada (admin vs user). Se não houver role,
      // consulta o estado da sessão via v3FetchAuthState como fallback.
      if (data && data.role) {
        if (data.role === 'admin') {
          location.href = 'admin.html';
        } else {
          location.href = 'profile.html';
        }
      } else {
        const state = await v3FetchAuthState();
        if (state.role === 'admin') {
          location.href = 'admin.html';
        } else {
          location.href = 'profile.html';
        }
      }
    } catch (err) {
      // Erro de rede ou indisponibilidade da API
      showToast('Falha de conexão com o servidor. Verifique sua rede ou tente mais tarde.', 'error');
    }
  });
}

// ---------------------------- Dados de exemplo ----------------------------
// Em produção, estes dados viriam de uma API/back-end.
// As imagens são placeholders do picsum.photos; substitua pelas suas fotos reais
// salvando-as em /assets e atualizando o campo images[] de cada produto.
// Use let here so that the list can be mutated (e.g. loaded from the API) without
// reassigning the variable.  Previously this was a const which led to
// runtime errors when assigning a new array.  See loadProducts() for
// details.
let products = [
  {
    id: 1,
    name: "Coleção Floral Aquarela",
    images: [
      "https://picsum.photos/seed/nails1a/800/800",
      "https://picsum.photos/seed/nails1b/800/800",
      "https://picsum.photos/seed/nails1c/800/800"
    ],
    price: 0.99,
    oldPrice: 4.98,
    rating: 4.8,
    reviews: 32,
    tags: ["floral", "aquarela", "3d"],
    description: "Películas florais com acabamento aquarelado e pedrarias delicadas.",
    stock: 20,
    sku: "FLA-001",
    best: true
  },
  {
    id: 2,
    name: "Adesivos Marmorizado Preto",
    images: [
      "https://picsum.photos/seed/nails2a/800/800",
      "https://picsum.photos/seed/nails2b/800/800"
    ],
    price: 1.49,
    oldPrice: 5.99,
    rating: 4.2,
    reviews: 12,
    tags: ["marmorizado", "preto", "luxo"],
    description: "Texturas marmorizadas em preto com veios prateados sutis.",
    stock: 15,
    sku: "MARM-PR",
    best: false
  },
  {
    id: 3,
    name: "Kit Lilás e Roxo",
    images: [
      "https://picsum.photos/seed/nails3a/800/800",
      "https://picsum.photos/seed/nails3b/800/800"
    ],
    price: 1.29,
    oldPrice: 4.99,
    rating: 4.6,
    reviews: 20,
    tags: ["lilás", "roxo", "minimalista"],
    description: "Combinação lilás e roxo com detalhes minimalistas.",
    stock: 25,
    sku: "LIL-ROX",
    best: true
  },
  {
    id: 4,
    name: "Coleção Nude Clássico",
    images: [
      "https://picsum.photos/seed/nails4a/800/800",
      "https://picsum.photos/seed/nails4b/800/800"
    ],
    price: 1.19,
    oldPrice: 4.59,
    rating: 3.8,
    reviews: 7,
    tags: ["nude", "clássico"],
    description: "Elegância discreta para qualquer ocasião.",
    stock: 10,
    sku: "NUDE-CL",
    best: false
  },
  {
    id: 5,
    name: "Películas com Glitter",
    images: [
      "https://picsum.photos/seed/nails5a/800/800",
      "https://picsum.photos/seed/nails5b/800/800",
      "https://picsum.photos/seed/nails5c/800/800"
    ],
    price: 1.79,
    oldPrice: 5.49,
    rating: 4.5,
    reviews: 18,
    tags: ["glitter", "brilho", "festas"],
    description: "Brilho intenso e fácil aplicação para ocasiões especiais.",
    stock: 12,
    sku: "GLIT-001",
    best: true
  },
  {
    id: 6,
    name: "Coleção Marmorizado Rosé",
    images: [
      "https://picsum.photos/seed/nails6a/800/800",
      "https://picsum.photos/seed/nails6b/800/800"
    ],
    price: 1.39,
    oldPrice: 4.89,
    rating: 4.0,
    reviews: 9,
    tags: ["marmorizado", "rosé", "elegante"],
    description: "Marmorizado rosé com veios dourados para um toque luxuoso.",
    stock: 18,
    sku: "MARM-RO",
    best: false
  },
  {
    id: 7,
    name: "Películas Preto e Dourado",
    images: [
      "https://picsum.photos/seed/nails7a/800/800",
      "https://picsum.photos/seed/nails7b/800/800"
    ],
    price: 1.99,
    oldPrice: 5.99,
    rating: 4.9,
    reviews: 42,
    tags: ["preto", "dourado", "luxo"],
    description: "Combinação sofisticada de preto com dourado em alto relevo.",
    stock: 8,
    sku: "PRE-DOU",
    best: true
  },
  {
    id: 8,
    name: "Minimalista Nude e Branco",
    images: [
      "https://picsum.photos/seed/nails8a/800/800",
      "https://picsum.photos/seed/nails8b/800/800"
    ],
    price: 0.89,
    oldPrice: 3.89,
    rating: 3.6,
    reviews: 5,
    tags: ["minimalista", "nude", "branco"],
    description: "Minimalismo elegante em tons nude e detalhes brancos.",
    stock: 30,
    sku: "MIN-NU",
    best: false
  },
  {
    id: 9,
    name: "Coleção Borboletas",
    images: [
      "https://picsum.photos/seed/nails9a/800/800",
      "https://picsum.photos/seed/nails9b/800/800",
      "https://picsum.photos/seed/nails9c/800/800"
    ],
    price: 1.69,
    oldPrice: 5.49,
    rating: 4.3,
    reviews: 14,
    tags: ["borboletas", "floral", "colorido"],
    description: "Borboletas delicadas em cores vibrantes e acabamento 3D.",
    stock: 16,
    sku: "BOR-001",
    best: true
  },
  {
    id: 10,
    name: "Coleção Geométrica",
    images: [
      "https://picsum.photos/seed/nails10a/800/800",
      "https://picsum.photos/seed/nails10b/800/800"
    ],
    price: 1.29,
    oldPrice: 4.49,
    rating: 4.1,
    reviews: 11,
    tags: ["geométrico", "modern", "3d"],
    description: "Desenhos geométricos modernos para um visual arrojado.",
    stock: 22,
    sku: "GEO-001",
    best: false
  },
  {
    id: 11,
    name: "Coleção Pastel Dream",
    images: [
      "https://picsum.photos/seed/nails11a/800/800",
      "https://picsum.photos/seed/nails11b/800/800"
    ],
    price: 1.59,
    oldPrice: 5.09,
    rating: 4.4,
    reviews: 16,
    tags: ["pastel", "aquarela", "sonho"],
    description: "Tons pastel suaves com efeito de sonho aquarelado.",
    stock: 14,
    sku: "PAS-DR",
    best: true
  },
  {
    id: 12,
    name: "Minimalista Preto e Branco",
    images: [
      "https://picsum.photos/seed/nails12a/800/800",
      "https://picsum.photos/seed/nails12b/800/800"
    ],
    price: 0.99,
    oldPrice: 3.99,
    rating: 3.7,
    reviews: 6,
    tags: ["preto", "branco", "minimalista"],
    description: "Design minimalista em preto e branco para qualquer ocasião.",
    stock: 20,
    sku: "MIN-PB",
    best: false
  }
];

// ----------------------- Ajuste de imagens por galeria -----------------------
/*
 * Carrega os produtos dinamicamente de /api/products. Converte o objeto
 * `images` em um array ordenado e mantém um mapeamento em
 * `imagesSizes`. Caso a requisição falhe, a lista estática definida
 * anteriormente permanece como fallback. Isso permite atualizar o
 * catálogo a partir de um arquivo JSON versionado no servidor sem
 * alterar o front‑end.
 */
async function loadProducts() {
  try {
    const res = await fetch('/api/products', { credentials: 'include' });
    if (!res.ok) throw new Error('Erro ao carregar catálogo');
    const data = await res.json();
    if (!Array.isArray(data)) throw new Error('Formato inesperado');
    const processed = data.map((p) => {
      const imagesSizes = p.images || p.imagesSizes || {};
      const keys = Object.keys(imagesSizes).sort((a, b) => parseInt(a) - parseInt(b));
      const images = keys.map((k) => imagesSizes[k]);
      return Object.assign({}, p, { imagesSizes, images });
    });
    // Update the existing products array in place to avoid reassigning
    // the variable (which would fail if it is a const).  This preserves
    // references to the original array used by other parts of the code.
    products.splice(0, products.length, ...processed);
  } catch (err) {
    console.warn('Falha ao carregar produtos dinâmicos:', err);
    // Caso a requisição à API falhe (ex.: ao abrir via file://), tenta carregar o arquivo products.json localmente
    try {
      const res2 = await fetch('products.json');
      if (res2.ok) {
        const data2 = await res2.json();
        if (Array.isArray(data2)) {
          const processed = data2.map((p) => {
            const imagesSizes = p.images || p.imagesSizes || {};
            const keys = Object.keys(imagesSizes).sort((a, b) => parseInt(a) - parseInt(b));
            const images = keys.map((k) => imagesSizes[k]);
            return Object.assign({}, p, { imagesSizes, images });
          });
          products.splice(0, products.length, ...processed);
        }
        return;
      }
    } catch (err2) {
      console.warn('Falha ao carregar catálogo local products.json:', err2);
    }
  }
}
// Esta função lê a chave `gallery` do localStorage (array de objetos) e
// substitui a primeira imagem de cada produto por uma imagem carregada no
// gerenciador admin. Caso existam menos imagens que produtos, apenas
// os primeiros N produtos serão atualizados. As imagens são esperadas
// como dataURL (string) ou propriedade url.
function q2LoadCustomGallery() {
  try {
    let gallery = [];
    try {
      gallery = JSON.parse(localStorage.getItem('gallery') || '[]');
    } catch (e) {
      gallery = [];
    }
    if (!Array.isArray(gallery) || gallery.length === 0) return;
    // Mantém apenas itens ativos (active !== false) e ordena pela propriedade order
    gallery = gallery
      .filter((item) => item && item.active !== false)
      .map((item, idx) => {
        // Garante que exista um campo order para ordenação
        return {
          ...item,
          order: typeof item.order === 'number' ? item.order : idx
        };
      })
      .sort((a, b) => a.order - b.order);
    gallery.forEach((g, idx) => {
      if (products[idx] && (g.dataURL || g.url)) {
        const img = g.dataURL || g.url;
        // Substitui a imagem principal e define todas as resoluções com a mesma imagem
        products[idx].images = [img];
        // Atualiza imagesSizes para que o srcset aponte para a imagem personalizada
        products[idx].imagesSizes = { '200': img, '400': img, '800': img };
      }
    });
  } catch (e) {
    console.warn('Erro ao carregar galeria personalizada:', e);
  }
}

// ------------------------------- Utilidades -------------------------------
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const $ = (sel, root = document) => root.querySelector(sel);
const currency = (n) => n.toLocaleString("pt-BR", { style: "currency", currency: "BRL" });

function percentOff(oldPrice, price) {
  if (!oldPrice || oldPrice <= price) return 0;
  return Math.round(100 - (price / oldPrice) * 100);
}

// Renderização de estrelas acessível (suporta meias estrelas)
function renderStars(rating = 0) {
  const full = Math.floor(rating);
  const half = rating - full >= 0.5 ? 1 : 0;
  const empty = 5 - full - half;
  let html = '<span class="stars simple" aria-hidden="true">';
  for (let i = 0; i < full; i++) html += '<span class="star full">★</span>';
  if (half) html += '<span class="star half">★</span>';
  for (let i = 0; i < empty; i++) html += '<span class="star empty">☆</span>';
  html += '</span>';
  return html;
}

// ------------------------- Estado de UI/filtragem -------------------------
let filters = {
  tags: [],
  priceMin: null,
  priceMax: null,
  ratingMin: 0,
  inStock: true
};
let searchTerm = "";
let sortOption = "relevance";
let perPage = 12;
let currentPage = 1;
let searchTimeout;

// ---------------------------- Carrinho persistente ------------------------
// Para maior resiliência, o carrinho é salvo no localStorage junto com
// um timestamp. Quando o carrinho expira (CART_EXPIRES_DAYS dias),
// ele é limpo automaticamente. Isso facilita a persistência sem
// depender de IndexedDB, mas permite upgrade futuro.
const CART_ITEMS_KEY = "queiti_cart_items";
const CART_EXPIRES_DAYS = 7;

// ---------------------------- Frete (estado) -----------------------------
// Estas variáveis armazenam a informação de frete calculado para o carrinho.
// O valor é zerado quando o carrinho é esvaziado ou quando o usuário ainda
// não calculou o frete. O serviço e prazo são usados apenas para exibir
// detalhes ao usuário.
let cartShippingCost = 0;
let cartShippingService = null;
let cartShippingPrazo = null;

// Chave de armazenamento do frete no localStorage
const CART_SHIPPING_KEY = 'queiti_cart_shipping';

/**
 * Obtém dados de frete salvos do localStorage.
 * @returns {{cost:number, service:string|null, prazo:number|null, cep:string|null}|null}
 */
function getCartShipping() {
  try {
    const raw = localStorage.getItem(CART_SHIPPING_KEY);
    if (!raw) return null;
    const data = JSON.parse(raw);
    if (data && typeof data === 'object' && 'cost' in data) return data;
    return null;
  } catch (e) {
    return null;
  }
}

/**
 * Salva dados de frete no localStorage. Se passar null, remove.
 * @param {object|null} data
 */
function setCartShipping(data) {
  if (data) {
    try {
      localStorage.setItem(CART_SHIPPING_KEY, JSON.stringify(data));
    } catch (_) {}
  } else {
    localStorage.removeItem(CART_SHIPPING_KEY);
  }
}
function getCart() {
  try {
    const raw = localStorage.getItem(CART_ITEMS_KEY);
    if (!raw) return [];
    const data = JSON.parse(raw);
    // Caso utilize o formato {items:[], timestamp}
    if (data && data.items && data.timestamp) {
      const ageMs = Date.now() - data.timestamp;
      const maxMs = CART_EXPIRES_DAYS * 24 * 3600 * 1000;
      if (ageMs > maxMs) {
        localStorage.removeItem(CART_ITEMS_KEY);
        return [];
      }
      return Array.isArray(data.items) ? data.items : [];
    }
    return Array.isArray(data) ? data : [];
  } catch (err) {
    return [];
  }
}
function setCart(cart) {
  const payload = { items: cart, timestamp: Date.now() };
  localStorage.setItem(CART_ITEMS_KEY, JSON.stringify(payload));
  updateCartCount();
  updateCartDrawer();
}

// ---------------------------- Toasts e feedback ---------------------------
// Cria um contêiner de toast uma única vez e exibe mensagens no canto
// inferior direito. Tipos suportados: success (padrão), error, warning.
let toastContainerInitialized = false;
function initToast() {
  if (toastContainerInitialized) return;
  toastContainerInitialized = true;
  const container = document.createElement('div');
  container.id = 'toastContainer';
  container.style.position = 'fixed';
  container.style.bottom = '20px';
  container.style.right = '20px';
  container.style.zIndex = '2000';
  container.style.display = 'flex';
  container.style.flexDirection = 'column';
  container.style.gap = '8px';
  document.body.appendChild(container);
}

function showToast(message, type = 'success') {
  initToast();
  const toast = document.createElement('div');
  toast.textContent = message;
  toast.style.padding = '12px 16px';
  toast.style.borderRadius = '8px';
  toast.style.color = '#fff';
  toast.style.minWidth = '200px';
  toast.style.boxShadow = '0 2px 6px rgba(0,0,0,0.2)';
  toast.style.fontSize = '0.875rem';
  toast.style.transition = 'opacity .3s ease, transform .3s ease';
  // Escolhe cor conforme tipo
  if (type === 'error') {
    toast.style.backgroundColor = '#d9534f';
  } else if (type === 'warning') {
    toast.style.backgroundColor = '#f0ad4e';
  } else {
    toast.style.backgroundColor = '#5cb85c';
  }
  // Atribui propriedades de acessibilidade: role, aria-live e aria-atomic
  // Para erros, usamos alerta assertivo; para sucesso e aviso, status educado
  const isError = type === 'error';
  toast.setAttribute('role', isError ? 'alert' : 'status');
  toast.setAttribute('aria-live', isError ? 'assertive' : 'polite');
  toast.setAttribute('aria-atomic', 'true');
  const container = document.getElementById('toastContainer');
  container.appendChild(toast);
  // Apresenta toast
  requestAnimationFrame(() => {
    toast.style.opacity = '1';
    toast.style.transform = 'translateY(-5px)';
  });
  // Remove após 4s
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(0)';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

// ---------------------------- Autenticação e dashboard --------------------
// Lê o token de autenticação salvo em localStorage ou nos cookies.
function getAuthToken() {
  // This function previously attempted to retrieve a JWT token from
  // localStorage or cookies.  To improve security, the site now relies
  // solely on the HttpOnly session cookie and does not read any token
  // from localStorage.  Always return null so that the Authorization
  // header is never set on requests.  The backend determines user
  // identity based on the session cookie.
  return null;
}

/**
 * Envia uma imagem em formato DataURL para o backend e retorna a URL
 * pública gerada.  O backend exige autenticação via cookie e opcional
 * cabeçalho Authorization (token JWT).  Em caso de erro, a
 * promise é rejeitada, permitindo fallback local.  Este helper é
 * usado no gerenciador de galeria para persistir as imagens no
 * servidor em vez de manter somente no localStorage.
 *
 * @param {string} dataURL - A imagem codificada como DataURL
 * @param {string} filename - Nome original do arquivo (para deduzir extensão)
 * @returns {Promise<string>} - Caminho relativo da imagem salva (p.ex. "/uploads/abc.png")
 */
async function v3UploadImageToServer(dataURL, filename) {
  try {
    const token = getAuthToken();
    const headers = { 'Content-Type': 'application/json' };
    if (token) headers.Authorization = 'Bearer ' + token;
    const res = await fetch('/api/admin/upload-image', {
      method: 'POST',
      credentials: 'include',
      headers,
      body: JSON.stringify({ filename, data: dataURL }),
    });
    if (!res.ok) {
      throw new Error('upload_failed');
    }
    const json = await res.json();
    if (!json || !json.url) throw new Error('invalid_response');
    return json.url;
  } catch (err) {
    // Rejeita para permitir fallback no chamador
    throw err;
  }
}

// Renderiza o gráfico de estatísticas usando Chart.js
function renderStatsChart(stats) {
  const ctx = document.getElementById('statsChart');
  if (!ctx || typeof Chart === 'undefined') return;
  const data = {
    labels: ['Usuários', 'Pedidos', 'Logs', 'Produtos'],
    datasets: [
      {
        label: 'Total',
        data: [stats.users, stats.orders, stats.logs, stats.products],
        backgroundColor: [
          'rgba(217,120,173,0.5)',
          'rgba(197,89,149,0.5)',
          'rgba(255,206,86,0.5)',
          'rgba(93,173,226,0.5)',
        ],
        borderColor: [
          'rgba(217,120,173,1)',
          'rgba(197,89,149,1)',
          'rgba(255,206,86,1)',
          'rgba(93,173,226,1)',
        ],
        borderWidth: 1,
      },
    ],
  };
  const options = {
    responsive: true,
    maintainAspectRatio: false,
    scales: {
      y: {
        beginAtZero: true,
        ticks: { precision: 0 },
      },
    },
  };
  // Destroy existing chart if present
  if (ctx.dataset.chartInstance) {
    ctx.dataset.chartInstance.destroy();
  }
  const chart = new Chart(ctx, { type: 'bar', data, options });
  ctx.dataset.chartInstance = chart;
}

/**
 * Renderiza o gráfico de vendas diárias usando Chart.js. Recebe um
 * array de objetos com campos {date, total} retornado pela API
 * /api/sales/daily.  Cada entrada corresponde ao total de vendas
 * daquele dia. O gráfico será do tipo 'bar' para evidenciar as
 * flutuações diárias de receita. Se o canvas já contiver um
 * gráfico anterior, ele é destruído antes de instanciar um novo.
 *
 * @param {Array<{date:string,total:number}>} dailyData
 */
function renderDailySalesChart(dailyData) {
  const ctx = document.getElementById('salesChart');
  if (!ctx || typeof Chart === 'undefined') return;
  // Extrai rótulos (datas) e valores
  const labels = dailyData.map((row) => row.date);
  const values = dailyData.map((row) => row.total);
  const data = {
    labels,
    datasets: [
      {
        label: 'Vendas diárias (R$)',
        data: values,
        borderWidth: 1,
      },
    ],
  };
  const options = {
    responsive: true,
    maintainAspectRatio: false,
    scales: {
      y: { beginAtZero: true, ticks: { precision: 0 } },
    },
  };
  // Destroi gráfico existente se existir
  if (ctx.dataset.chartInstance) {
    ctx.dataset.chartInstance.destroy();
  }
  const chart = new Chart(ctx, { type: 'bar', data, options });
  ctx.dataset.chartInstance = chart;
}

// Renderiza lista de logs recentes
// Mantém em cache os logs carregados do servidor para permitir filtros e exportação.
let adminLogsCache = [];

// Renderiza lista de logs recentes. Além de exibir, atualiza o cache.
function renderLogsList(logs) {
  const container = document.getElementById('logsList');
  if (!container) return;
  // Atualiza cache para filtros e exportação
  adminLogsCache = Array.isArray(logs) ? logs.slice() : [];
  // Renderiza conteúdo com base na lista fornecida
  container.innerHTML = '';
  if (!Array.isArray(logs) || logs.length === 0) {
    const li = document.createElement('li');
    li.textContent = 'Nenhum log encontrado.';
    container.appendChild(li);
    return;
  }
  logs.forEach((log) => {
    const li = document.createElement('li');
    const date = document.createElement('span');
    date.className = 'log-date';
    date.textContent = new Date(log.created_at).toLocaleString();
    const action = document.createElement('span');
    action.className = 'log-action';
    action.textContent = log.action;
    const details = document.createElement('span');
    details.className = 'log-details';
    details.textContent = log.details || '';
    li.appendChild(date);
    li.appendChild(action);
    li.appendChild(details);
    container.appendChild(li);
  });
}

/**
 * Filtra os logs exibidos com base em um termo de busca.  A busca
 * procura o termo (case-insensitive) nos campos action e details.  Se
 * nenhum termo for informado, exibe a lista completa.  Se não houver
 * logs no cache, nada é renderizado.
 * @param {string} searchTerm
 */
function filterLogs(searchTerm) {
  const term = (searchTerm || '').trim().toLowerCase();
  if (!term) {
    renderLogsList(adminLogsCache);
    return;
  }
  const filtered = adminLogsCache.filter((log) => {
    const a = (log.action || '').toLowerCase();
    const d = (log.details || '').toLowerCase();
    return a.includes(term) || d.includes(term);
  });
  renderLogsList(filtered);
}

/**
 * Gera e inicia o download de um arquivo CSV contendo todos os logs
 * atualmente armazenados no cache.  O CSV terá colunas Data, Ação e
 * Detalhes.  Se não houver logs no cache, exibe um aviso ao
 * usuário via toast.
 */
function exportLogsToCsv() {
  if (!Array.isArray(adminLogsCache) || adminLogsCache.length === 0) {
    showToast('Nenhum log para exportar.', 'error');
    return;
  }
  let csv = 'Data,Ação,Detalhes\n';
  adminLogsCache.forEach((log) => {
    const date = new Date(log.created_at).toLocaleString();
    const action = (log.action || '').replace(/"/g, '""');
    const details = (log.details || '').replace(/"/g, '""');
    // Envolve valores com vírgula/aspas entre aspas duplas
    csv += `"${date}","${action}","${details}"\n`;
  });
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'logs.csv';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// Inicializa o dashboard de administração: busca estatísticas e logs
async function initAdminDashboard() {
  try {
    const token = getAuthToken();
    const headers = token ? { Authorization: 'Bearer ' + token } : {};
    // Fetch stats
    const statsRes = await fetch('/api/stats', { credentials: 'include', headers });
    if (statsRes.ok) {
      const stats = await statsRes.json();
      renderStatsChart(stats);
    }
    // Fetch logs
    const logsRes = await fetch('/api/system-logs?limit=20', { credentials: 'include', headers });
    if (logsRes.ok) {
      const logs = await logsRes.json();
      renderLogsList(logs);
      // Configura filtros e exportação após carregar logs
      const searchInput = document.getElementById('logsSearch');
      if (searchInput && !searchInput.dataset.listenerAttached) {
        // Usa input em vez de keyup para capturar colagens etc.
        searchInput.addEventListener('input', (ev) => {
          filterLogs(ev.target.value);
        });
        searchInput.dataset.listenerAttached = 'true';
      }
      const exportBtn = document.getElementById('logsExportBtn');
      if (exportBtn && !exportBtn.dataset.listenerAttached) {
        exportBtn.addEventListener('click', () => {
          exportLogsToCsv();
        });
        exportBtn.dataset.listenerAttached = 'true';
      }
    }

    // Fetch daily sales data (optional)
    try {
      const salesRes = await fetch('/api/sales/daily', { credentials: 'include', headers });
      if (salesRes.ok) {
        const daily = await salesRes.json();
        if (Array.isArray(daily) && daily.length) {
          renderDailySalesChart(daily);
        }
      }
    } catch (err) {
      // Ignora erros silenciosamente; o gráfico simplesmente não será exibido
    }
  } catch (err) {
    console.error(err);
    showToast('Erro ao carregar dashboard do admin.', 'error');
  }

    // Carrega resumo de vendas (total, quantidade de pedidos e ticket médio)
    try {
      const summaryEl = document.getElementById('adminMetricsSummary');
      if (summaryEl) {
        const orders = await fetchAdminOrders({});
        if (orders && Array.isArray(orders) && orders.length > 0) {
          let totalRevenue = 0;
          let orderCount = 0;
          orders.forEach((o) => {
            if (typeof o.total === 'number') {
              totalRevenue += o.total;
              orderCount += 1;
            }
          });
          const average = orderCount ? totalRevenue / orderCount : 0;
          renderRevenueMetrics(totalRevenue, orderCount, average);
        } else {
          // Caso não haja pedidos, zera métricas
          renderRevenueMetrics(0, 0, 0);
        }
      }
    } catch (err) {
      console.error('Erro ao carregar resumo de vendas:', err);
    }

  // Após carregar estatísticas e logs, inicializa a área de pedidos para administradores.
  try {
    await initAdminOrders();
  } catch (err) {
    // Se falhar (ex.: falta de permissão), apenas registra e segue.
    console.error('Erro ao carregar pedidos admin:', err);
  }

  // Carrega e exibe métricas de desempenho se houver a seção de métricas
  try {
    const metricsSection = document.getElementById('metricsSection');
    if (metricsSection) {
      const metrics = await fetchMetrics();
      if (metrics) {
        renderMetrics(metrics);
        metricsSection.style.display = '';
      }
    }
  } catch (err) {
    console.error('Erro ao carregar métricas:', err);
  }
}

/*
 * ------------------------ Administração de Pedidos ------------------------
 *
 * As funções a seguir tratam do carregamento, renderização e atualização
 * dos pedidos pelo administrador. Elas dependem das rotas
 * `/api/admin/orders` (listagem) e `/api/admin/orders/:id/status`
 * definidas no servidor.
 */

/**
 * Busca a lista de pedidos segundo filtros de data e status. Se omitidos,
 * retorna todos. É usada somente no painel de admin.
 * @param {Object} filters Filtros opcionais { start, end, status }
 * @returns {Promise<Array>} Um array de pedidos ou null em caso de erro.
 */
async function fetchAdminOrders(filters = {}) {
  const params = new URLSearchParams();
  if (filters.start) params.append('start', filters.start);
  if (filters.end) params.append('end', filters.end);
  if (filters.status) params.append('status', filters.status);
  const query = params.toString();
  const url = '/api/admin/orders' + (query ? '?' + query : '');
  try {
    const token = getAuthToken();
    const headers = token ? { Authorization: 'Bearer ' + token } : {};
    const res = await fetch(url, { credentials: 'include', headers });
    if (!res.ok) throw new Error('Falha ao buscar pedidos');
    const data = await res.json();
    return data;
  } catch (err) {
    console.error(err);
    showToast('Erro ao obter pedidos.', 'error');
    return null;
  }
}

/**
 * Renderiza a tabela de pedidos no painel de admin. Substitui o corpo
 * da tabela por linhas construídas a partir do array de pedidos.
 * Cada pedido deve conter id, email (cliente), created_at, total, items_count e status.
 * @param {Array} orders
 */
function renderAdminOrders(orders) {
  const table = document.getElementById('ordersTable');
  if (!table) return;
  const tbody = table.querySelector('tbody');
  tbody.innerHTML = '';
  if (!Array.isArray(orders) || orders.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 7;
    td.textContent = 'Nenhum pedido encontrado.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  orders.forEach((order) => {
    const tr = document.createElement('tr');
    tr.dataset.id = order.id;
    // Pedido ID
    const idTd = document.createElement('td');
    idTd.textContent = order.id;
    tr.appendChild(idTd);
    // Cliente (email)
    const emailTd = document.createElement('td');
    emailTd.textContent = order.email || order.user_email || '';
    tr.appendChild(emailTd);
    // Data
    const dateTd = document.createElement('td');
    dateTd.textContent = new Date(order.created_at).toLocaleString();
    tr.appendChild(dateTd);
    // Total
    const totalTd = document.createElement('td');
    totalTd.textContent = formatPrice(order.total);
    tr.appendChild(totalTd);
    // Itens
    const itemsTd = document.createElement('td');
    itemsTd.textContent = order.items_count != null ? order.items_count.toString() : '';
    tr.appendChild(itemsTd);
    // Status (select)
    const statusTd = document.createElement('td');
    const sel = document.createElement('select');
    sel.className = 'order-status-select';
    ['novo','confirmado','enviado'].forEach((st) => {
      const opt = document.createElement('option');
      opt.value = st;
      opt.textContent = st.charAt(0).toUpperCase() + st.slice(1);
      if ((order.status || 'novo') === st) opt.selected = true;
      sel.appendChild(opt);
    });
    sel.addEventListener('change', async (ev) => {
      const newStatus = ev.target.value;
      await updateOrderStatus(order.id, newStatus);
    });
    statusTd.appendChild(sel);
    tr.appendChild(statusTd);
    // Ações: visualizar
    const actionsTd = document.createElement('td');
    const viewBtn = document.createElement('button');
    viewBtn.className = 'btn outline btn-sm';
    viewBtn.type = 'button';
    viewBtn.textContent = 'Ver';
    viewBtn.addEventListener('click', async () => {
      await viewOrderDetails(order.id);
    });
    actionsTd.appendChild(viewBtn);
    tr.appendChild(actionsTd);
    tbody.appendChild(tr);
  });
}

/**
 * Atualiza o status de um pedido. Envia uma requisição ao backend e,
 * em caso de sucesso, mostra um toast. Em caso de erro, restaura o
 * valor do select ao status anterior e mostra um toast de erro.
 * @param {string} orderId
 * @param {string} newStatus
 */
async function updateOrderStatus(orderId, newStatus) {
  try {
    const token = getAuthToken();
    const headers = { 'Content-Type': 'application/json' };
    if (token) headers.Authorization = 'Bearer ' + token;
    const res = await fetch(`/api/admin/orders/${orderId}/status`, {
      method: 'PUT',
      credentials: 'include',
      headers,
      body: JSON.stringify({ status: newStatus })
    });
    if (!res.ok) throw new Error('Falha ao atualizar status');
    showToast('Status do pedido atualizado!', 'success');
  } catch (err) {
    console.error(err);
    showToast('Erro ao atualizar status.', 'error');
    // Atualiza o select de volta ao valor anterior
    const row = document.querySelector(`tr[data-id="${orderId}"]`);
    if (row) {
      const select = row.querySelector('select.order-status-select');
      // Se o select ainda tiver uma opção selecionada, reverte
      if (select) {
        // simplificação: recarregar pedidos para refletir valor original
        initAdminOrders();
      }
    }
  }
}

/**
 * Exibe os detalhes de um pedido (lista de itens) em um alerta simples.
 * Pode ser melhorado para um modal acessível, mas já oferece a
 * informação essencial ao administrador.
 * @param {string} orderId
 */
async function viewOrderDetails(orderId) {
  try {
    const token = getAuthToken();
    const headers = token ? { Authorization: 'Bearer ' + token } : {};
    const res = await fetch(`/api/admin/orders/${orderId}`, { credentials: 'include', headers });
    if (!res.ok) throw new Error('Falha ao obter detalhes do pedido');
    const order = await res.json();
    // Monta mensagem
    let msg = `Pedido: ${order.id}\nCliente: ${order.email}\nData: ${new Date(order.created_at).toLocaleString()}\nStatus: ${order.status}\nTotal: ${formatPrice(order.total)}\nItens:`;
    if (Array.isArray(order.items)) {
      order.items.forEach((item) => {
        msg += `\n - ${item.name} (x${item.quantity}) — ${formatPrice(item.price)} cada`;
      });
    }
    alert(msg);
  } catch (err) {
    console.error(err);
    showToast('Erro ao carregar detalhes do pedido.', 'error');
  }
}

/*
 * ------------------------ Métricas de desempenho ------------------------
 *
 * Estas funções carregam as métricas de latência do servidor via
 * endpoint /api/metrics (que requer credenciais de administrador).
 * Elas populam a seção de métricas no painel de administração.
 */

/**
 * Busca métricas de desempenho do servidor. Retorna um objeto com
 * total de requisições, média (ms), p95 e p99 (ms), ou null em caso
 * de erro ou falta de permissão.
 * @returns {Promise<{total:number, averageMs:number, p95Ms:number, p99Ms:number}|null>}
 */
async function fetchMetrics() {
  try {
    const state = await v3FetchAuthState();
    if (!state.authenticated || state.role !== 'admin') return null;
    const token = getAuthToken();
    const headers = token ? { Authorization: 'Bearer ' + token } : {};
    const res = await fetch('/api/metrics', { credentials: 'include', headers });
    if (!res.ok) return null;
    const data = await res.json();
    return data;
  } catch (err) {
    console.error('Erro ao buscar métricas:', err);
    return null;
  }
}

/**
 * Preenche a seção de métricas na interface com dados fornecidos.
 * @param {{total:number, averageMs:number, p95Ms:number, p99Ms:number}} metrics
 */
function renderMetrics(metrics) {
  if (!metrics) return;
  const totalEl = document.getElementById('metricsTotal');
  const avgEl = document.getElementById('metricsAverage');
  const p95El = document.getElementById('metricsP95');
  const p99El = document.getElementById('metricsP99');
  if (totalEl) totalEl.textContent = metrics.total || 0;
  if (avgEl) avgEl.textContent = metrics.averageMs != null ? metrics.averageMs.toFixed(2) : '0';
  if (p95El) p95El.textContent = metrics.p95Ms != null ? metrics.p95Ms.toFixed(2) : '0';
  if (p99El) p99El.textContent = metrics.p99Ms != null ? metrics.p99Ms.toFixed(2) : '0';
}

/**
 * Atualiza os elementos do resumo de vendas no painel admin. Recebe
 * total de vendas (em reais), número total de pedidos e ticket médio. Utiliza
 * formatPrice para valores monetários.  Se os elementos não
 * existirem, não faz nada.
 * @param {number} total
 * @param {number} count
 * @param {number} average
 */
function renderRevenueMetrics(total, count, average) {
  const totalEl = document.getElementById('adminTotalRevenue');
  const countEl = document.getElementById('adminOrderCount');
  const avgEl = document.getElementById('adminAverageTicket');
  if (totalEl) totalEl.textContent = formatPrice(total);
  if (countEl) countEl.textContent = count != null ? count.toString() : '0';
  if (avgEl) avgEl.textContent = formatPrice(average);
}

/**
 * Inicializa a seção de pedidos no painel de admin. Configura os
 * manipuladores de filtro e carrega a primeira lista. Caso o usuário
 * não seja administrador, a seção será escondida.
 */
async function initAdminOrders() {
  const section = document.getElementById('ordersSection');
  if (!section) return;
  // Verifica se o usuário é admin
  const state = await v3FetchAuthState();
  if (!state.authenticated || state.role !== 'admin') {
    section.style.display = 'none';
    return;
  }
  section.style.display = '';
  const form = document.getElementById('ordersFilterForm');
  const startInput = document.getElementById('ordersStartDate');
  const endInput = document.getElementById('ordersEndDate');
  const statusSelect = document.getElementById('ordersStatusFilter');
  const filterBtn = document.getElementById('ordersFilterBtn');
  const refreshBtn = document.getElementById('ordersRefreshBtn');
  const loadOrders = async () => {
    const filters = {};
    if (startInput && startInput.value) filters.start = startInput.value;
    if (endInput && endInput.value) filters.end = endInput.value;
    if (statusSelect && statusSelect.value) filters.status = statusSelect.value;
    const orders = await fetchAdminOrders(filters);
    if (orders) renderAdminOrders(orders);
  };
  if (filterBtn) filterBtn.addEventListener('click', loadOrders);
  if (refreshBtn) refreshBtn.addEventListener('click', () => {
    // Limpa campos e recarrega
    if (startInput) startInput.value = '';
    if (endInput) endInput.value = '';
    if (statusSelect) statusSelect.value = '';
    loadOrders();
  });
  // Carrega inicialmente
  await loadOrders();
}

// Inicializa a página de perfil do usuário. Preenche campos com
// informações do usuário autenticado, permite editar nome/e-mail e
// alterar a senha, e carrega pedidos (se houver). Requer que o
// backend exponha as rotas /api/auth/me, /api/auth/update-profile,
// /api/auth/change-password e /api/orders.
async function initProfilePage() {
  // Apenas executa se houver formulário de perfil
  const profileForm = document.getElementById('profileForm');
  if (!profileForm) return;
  // Preenche dados do usuário e armazena para uso posterior
  let currentUser = null;
  try {
    const token = getAuthToken();
    const headers = token ? { Authorization: 'Bearer ' + token } : {};
    const res = await fetch('/api/auth/me', { credentials: 'include', headers });
    if (res.ok) {
      const user = await res.json();
      if (user && user.name) {
        document.getElementById('profileName').value = user.name;
      }
      if (user && user.email) {
        document.getElementById('profileEmail').value = user.email;
      }
      // armazena usuário para carregar contribuições do fórum
      currentUser = user;
      const greetEl = document.getElementById('profileGreeting');
      if (greetEl) greetEl.textContent = `Olá, ${user.name || user.email}!`;
    }
  } catch (err) {
    console.error(err);
    showToast('Erro ao obter dados do perfil.', 'error');
  }
  // Lida com atualização de perfil
  profileForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const name = document.getElementById('profileName').value.trim();
    const email = document.getElementById('profileEmail').value.trim();
    if (!name || !email) {
      showToast('Preencha nome e e‑mail.', 'error');
      return;
    }
    try {
      const token = getAuthToken();
      const headers = { 'Content-Type': 'application/json' };
      if (token) headers.Authorization = 'Bearer ' + token;
      const res = await fetch('/api/auth/update-profile', {
        method: 'POST',
        credentials: 'include',
        headers,
        body: JSON.stringify({ name, email }),
      });
      if (res.status === 409) {
        showToast('E‑mail já em uso.', 'error');
        return;
      }
      if (!res.ok) {
        showToast('Erro ao atualizar perfil.', 'error');
        return;
      }
      showToast('Perfil atualizado com sucesso!', 'success');
    } catch (err) {
      console.error(err);
      showToast('Erro ao atualizar perfil.', 'error');
    }
  });
  // Lida com mudança de senha
  const changePasswordForm = document.getElementById('changePasswordForm');
  if (changePasswordForm) {
    changePasswordForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const currentPwd = document.getElementById('currentPassword').value;
      const newPwd = document.getElementById('newPassword').value;
      const confirmPwd = document.getElementById('confirmPassword').value;
      if (!currentPwd || !newPwd || !confirmPwd) {
        showToast('Preencha todos os campos de senha.', 'error');
        return;
      }
      if (newPwd !== confirmPwd) {
        showToast('As novas senhas não coincidem.', 'error');
        return;
      }
      // Verifica força da nova senha
      const strong = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/.test(newPwd);
      if (!strong) {
        showToast('A nova senha deve ter pelo menos 8 caracteres e conter letras maiúsculas, minúsculas e números.', 'error');
        return;
      }
      try {
        const token = getAuthToken();
        const headers = { 'Content-Type': 'application/json' };
        if (token) headers.Authorization = 'Bearer ' + token;
        const res = await fetch('/api/auth/change-password', {
          method: 'POST',
          credentials: 'include',
          headers,
          body: JSON.stringify({ currentPassword: currentPwd, newPassword: newPwd }),
        });
        if (res.status === 401) {
          showToast('Senha atual incorreta.', 'error');
          return;
        }
        if (res.status === 400) {
          const data = await res.json().catch(() => null);
          if (data && data.error === 'weak password') {
            showToast('A nova senha é fraca.', 'error');
          } else {
            showToast('Erro ao alterar senha.', 'error');
          }
          return;
        }
        if (!res.ok) {
          showToast('Erro ao alterar senha.', 'error');
          return;
        }
        showToast('Senha alterada com sucesso!', 'success');
        changePasswordForm.reset();
      } catch (err) {
        console.error(err);
        showToast('Erro ao alterar senha.', 'error');
      }
    });
  }
  // Carrega pedidos
  const orderListEl = document.getElementById('orderList');
  if (orderListEl) {
    try {
      const token = getAuthToken();
      const headers = token ? { Authorization: 'Bearer ' + token } : {};
      const res = await fetch('/api/orders', { credentials: 'include', headers });
      if (res.ok) {
        const orders = await res.json();
        if (!Array.isArray(orders) || orders.length === 0) {
          orderListEl.innerHTML = '<p>Nenhum pedido encontrado.</p>';
        } else {
          const ul = document.createElement('ul');
          ul.className = 'q2-order-list';
          orders.forEach((order) => {
            const li = document.createElement('li');
            li.textContent = `${new Date(order.created_at).toLocaleDateString()} – Total: R$ ${order.total.toFixed(2)}`;
            ul.appendChild(li);
          });
          orderListEl.innerHTML = '';
          orderListEl.appendChild(ul);
        }
      } else {
        orderListEl.innerHTML = '<p>Erro ao carregar pedidos.</p>';
      }
    } catch (err) {
      console.error(err);
      orderListEl.innerHTML = '<p>Erro ao carregar pedidos.</p>';
    }
  }

  // Função para carregar e exibir as participações do usuário no fórum
  function renderUserForumContributions() {
    // Somente executa se houver contêineres na página
    const topicsContainer = document.getElementById('userTopicsList');
    const commentsContainer = document.getElementById('userCommentsList');
    if (!topicsContainer || !commentsContainer) return;
    // Limpa containers
    topicsContainer.innerHTML = '';
    commentsContainer.innerHTML = '';
    // Exige usuário autenticado
    if (!currentUser || !currentUser.id) {
      topicsContainer.innerHTML = '<p>Faça login para ver seus tópicos.</p>';
      commentsContainer.innerHTML = '<p>Faça login para ver suas respostas.</p>';
      return;
    }
    // Carrega tópicos do fórum via localStorage (se existir)
    let forumTopics = [];
    try {
      forumTopics = q2ForumLoadTopics();
      if (!Array.isArray(forumTopics)) forumTopics = [];
    } catch (_e) {
      forumTopics = [];
    }
    // Filtra tópicos do usuário
    const myTopics = forumTopics.filter((t) => t.authorId === currentUser.id);
    if (myTopics.length === 0) {
      topicsContainer.innerHTML = '<p>Você ainda não criou nenhum tópico.</p>';
    } else {
      const ul = document.createElement('ul');
      myTopics.forEach((t) => {
        const li = document.createElement('li');
        const a = document.createElement('a');
        a.href = `contato.html?topicId=${encodeURIComponent(t.id)}`;
        a.textContent = t.title;
        a.setAttribute('aria-label', `Abrir tópico ${t.title}`);
        li.appendChild(a);
        // data extra: data e número de comentários
        const meta = document.createElement('span');
        meta.style.marginLeft = '0.25rem';
        const dateStr = new Date(t.createdAt).toLocaleDateString('pt-BR');
        const commentsCount = t.comments.length;
        meta.textContent = `(${dateStr} • ${commentsCount} comentário${commentsCount === 1 ? '' : 's'})`;
        li.appendChild(meta);
        ul.appendChild(li);
      });
      topicsContainer.appendChild(ul);
    }
    // Filtra comentários do usuário
    const myComments = [];
    forumTopics.forEach((topic) => {
      if (Array.isArray(topic.comments)) {
        topic.comments.forEach((c) => {
          if (c.authorId === currentUser.id) {
            myComments.push({
              comment: c,
              topicTitle: topic.title,
              topicId: topic.id
            });
          }
        });
      }
    });
    if (myComments.length === 0) {
      commentsContainer.innerHTML = '<p>Você ainda não respondeu nenhum tópico.</p>';
    } else {
      const ul = document.createElement('ul');
      myComments.forEach((item) => {
        const li = document.createElement('li');
        const a = document.createElement('a');
        a.href = `contato.html?topicId=${encodeURIComponent(item.topicId)}`;
        // Texto de link: parte do conteúdo + (título do tópico)
        let snippet = item.comment.content;
        if (snippet.length > 60) snippet = snippet.substring(0, 57) + '...';
        a.textContent = snippet;
        a.setAttribute('aria-label', `Abrir resposta em ${item.topicTitle}`);
        li.appendChild(a);
        const meta = document.createElement('span');
        meta.style.marginLeft = '0.25rem';
        const dateStr = new Date(item.comment.createdAt).toLocaleDateString('pt-BR');
        meta.textContent = `(${dateStr} • tópico: ${item.topicTitle})`;
        li.appendChild(meta);
        ul.appendChild(li);
      });
      commentsContainer.appendChild(ul);
    }
  }

  // Após carregar informações básicas e pedidos, carregue contribuições do fórum
  renderUserForumContributions();

  // Carrega sessões ativas (histórico de dispositivos)
  async function loadUserSessions() {
    const container = document.getElementById('sessionList');
    if (!container) return;
    container.innerHTML = '<p>Carregando...</p>';
    try {
      const token = getAuthToken();
      const headers = token ? { Authorization: 'Bearer ' + token } : {};
      const res = await fetch('/api/auth/sessions', { credentials: 'include', headers });
      if (!res.ok) {
        container.innerHTML = '<p>Erro ao carregar sessões.</p>';
        return;
      }
      const sessions = await res.json();
      if (!Array.isArray(sessions) || sessions.length === 0) {
        container.innerHTML = '<p>Nenhuma sessão ativa encontrada.</p>';
        return;
      }
      // Cria tabela de sessões
      const table = document.createElement('table');
      table.className = 'q2-session-table';
      const thead = document.createElement('thead');
      thead.innerHTML = '<tr><th>Início</th><th>Expira</th><th>IP</th><th>Dispositivo</th><th>Ações</th></tr>';
      table.appendChild(thead);
      const tbody = document.createElement('tbody');
      sessions.forEach((sess) => {
        const tr = document.createElement('tr');
        if (sess.is_current) tr.classList.add('current-session');
        const created = new Date(sess.created_at);
        const expires = new Date(sess.expires_at);
        tr.innerHTML = `
          <td>${created.toLocaleString('pt-BR')}</td>
          <td>${expires.toLocaleString('pt-BR')}</td>
          <td>${sess.ip || '-'}</td>
          <td>${sess.user_agent ? sess.user_agent.substring(0, 50) : '-'}</td>
          <td></td>
        `;
        // Botão de encerrar sessão (não mostra para sessão atual)
        if (!sess.is_current) {
          const btn = document.createElement('button');
          btn.textContent = 'Encerrar';
          btn.className = 'btn danger small';
          btn.setAttribute('aria-label', 'Encerrar sessão');
          btn.addEventListener('click', async () => {
            try {
              const token = getAuthToken();
              const headers = token ? { Authorization: 'Bearer ' + token } : {};
              const delRes = await fetch('/api/auth/sessions/' + encodeURIComponent(sess.id), {
                method: 'DELETE',
                credentials: 'include',
                headers,
              });
              if (delRes.ok) {
                showToast('Sessão encerrada.', 'success');
                // Remove linha da tabela
                tr.remove();
                // Se todas linhas removidas, mostra mensagem
                if (!tbody.querySelector('tr')) {
                  container.innerHTML = '<p>Nenhuma sessão ativa encontrada.</p>';
                }
              } else if (delRes.status === 404) {
                showToast('Sessão não encontrada.', 'error');
              } else {
                showToast('Erro ao encerrar sessão.', 'error');
              }
            } catch (err) {
              console.error(err);
              showToast('Erro ao encerrar sessão.', 'error');
            }
          });
          tr.querySelector('td:last-child').appendChild(btn);
        } else {
          tr.querySelector('td:last-child').textContent = 'Atual';
        }
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      container.innerHTML = '';
      container.appendChild(table);
    } catch (err) {
      console.error(err);
      container.innerHTML = '<p>Erro ao carregar sessões.</p>';
    }
  }
  loadUserSessions();
}
function updateCartCount() {
  const cart = getCart();
  const total = cart.reduce((sum, item) => sum + item.quantity, 0);
  const countEl = $("#cartCount");
  if (countEl) {
    countEl.textContent = String(total);
    countEl.classList.remove("bump");
    void countEl.offsetWidth;
    countEl.classList.add("bump");
  }
  // Atualiza o contador do botão flutuante (se existir)
  const mobileCountEl = $("#mobileCartCount");
  if (mobileCountEl) {
    mobileCountEl.textContent = String(total);
  }
}

function addToCart(id) {
  const cart = getCart();
  const item = cart.find((i) => i.id === id);
  if (item) {
    item.quantity += 1;
  } else {
    cart.push({ id, quantity: 1 });
  }
  setCart(cart);
}
function removeFromCart(id) {
  let cart = getCart().filter((i) => i.id !== id);
  setCart(cart);
}
function updateItemQuantity(id, qty) {
  const cart = getCart();
  const item = cart.find((i) => i.id === id);
  if (!item) return;
  item.quantity = qty;
  if (item.quantity <= 0) {
    removeFromCart(id);
  } else {
    setCart(cart);
  }
}

// ----------------------- Filtros e ordenação -----------------------
function populateTagFilters() {
  const tags = [...new Set(products.flatMap((p) => p.tags))].sort();
  const container = $("#filterTags");
  if (!container) return;
  container.innerHTML = "";
  const frag = document.createDocumentFragment();
  tags.forEach((tag) => {
    const id = `tag-${tag}`;
    const label = document.createElement("label");
    label.innerHTML = `<input type="checkbox" value="${tag}" id="${id}"> ${tag.charAt(0).toUpperCase() + tag.slice(1)}`;
    frag.appendChild(label);
  });
  container.appendChild(frag);
}

function updateFiltersFromUI() {
  const tagsEl = $("#filterTags");
  if (tagsEl) {
    filters.tags = Array.from(tagsEl.querySelectorAll("input[type='checkbox']:checked")).map((cb) => cb.value);
  }
  const minVal = parseFloat($("#priceMin")?.value);
  const maxVal = parseFloat($("#priceMax")?.value);
  filters.priceMin = Number.isFinite(minVal) ? minVal : null;
  filters.priceMax = Number.isFinite(maxVal) ? maxVal : null;
  const ratingInput = document.querySelector("input[name='ratingMin']:checked");
  filters.ratingMin = parseFloat(ratingInput ? ratingInput.value : 0) || 0;
  const inStockEl = $("#inStock");
  filters.inStock = inStockEl ? inStockEl.checked : true;
}

// ----------------------- Busca: Normalização de Strings -----------------------
// Remove acentos (diacríticos) e converte a string para minúsculas.
// Ajuda a comparar nomes e descrições de produtos com o termo de busca
// de forma flexível (por exemplo, "ação" e "acao" serão tratados da mesma forma).
function normalizeString(str) {
  return (str || '')
    .toString()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
}

function applyFilters(list) {
  return list.filter((p) => {
    // Filter by selected tags
    if (filters.tags.length && !filters.tags.some((t) => p.tags.includes(t))) return false;
    // Filter by price range
    if (filters.priceMin !== null && p.price < filters.priceMin) return false;
    if (filters.priceMax !== null && p.price > filters.priceMax) return false;
    // Filter by rating
    if (filters.ratingMin > 0 && p.rating < filters.ratingMin) return false;
    // Filter by stock availability
    if (filters.inStock && p.stock <= 0) return false;
    // Normalize and compare search term against name and description
    const term = normalizeString(searchTerm);
    if (term) {
      const nameNorm = normalizeString(p.name);
      const descNorm = normalizeString(p.description || '');
      if (!nameNorm.includes(term) && !descNorm.includes(term)) return false;
    }
    return true;
  });
}

function applySort(list) {
  const arr = [...list];
  switch (sortOption) {
    case "priceAsc":
      arr.sort((a, b) => a.price - b.price);
      break;
    case "priceDesc":
      arr.sort((a, b) => b.price - a.price);
      break;
    case "rating":
      arr.sort((a, b) => b.rating - a.rating);
      break;
    case "best":
      arr.sort((a, b) => b.reviews * b.rating - a.reviews * a.rating);
      break;
    default:
      arr.sort((a, b) => (b.best ? 1 : 0) - (a.best ? 1 : 0));
      break;
  }
  return arr;
}

function paginate(list) {
  const totalPages = Math.max(1, Math.ceil(list.length / perPage));
  if (currentPage > totalPages) currentPage = 1;
  const start = (currentPage - 1) * perPage;
  const slice = list.slice(start, start + perPage);
  updatePaginationControls(totalPages);
  const resultCountEl = $("#resultCount");
  if (resultCountEl) resultCountEl.textContent = list.length.toString();
  return slice;
}

function updatePaginationControls(totalPages) {
  const nav = $("#pagination");
  if (!nav) return;
  nav.innerHTML = "";
  if (totalPages <= 1) return;
  for (let i = 1; i <= totalPages; i++) {
    const btn = document.createElement("button");
    btn.textContent = String(i);
    if (i === currentPage) btn.classList.add("active");
    btn.addEventListener("click", () => {
      currentPage = i;
      renderCatalog();
    });
    nav.appendChild(btn);
  }
}

// ------------------------- Renderização dos cards -------------------------
function renderProducts(list) {
  const grid = $("#productGrid");
  if (!grid) return;
  grid.innerHTML = "";
  const frag = document.createDocumentFragment();
    list.forEach((p) => {
    const off = percentOff(p.oldPrice, p.price);
    const keys = Object.keys(p.imagesSizes || {}).sort((a, b) => parseInt(a) - parseInt(b));
    const srcset = keys.map((k) => `${p.imagesSizes[k]} ${k}w`).join(', ');
    const defaultSrc = (p.imagesSizes && (p.imagesSizes['200'] || p.imagesSizes[keys[0]])) || (p.images && p.images[0]);
    const card = document.createElement("article");
    card.className = "product-card";
    card.dataset.id = p.id;
    // Schema.org markup for Product
    card.setAttribute('itemscope', '');
    card.setAttribute('itemtype', 'https://schema.org/Product');
    card.innerHTML = `
      <figure class="product-media">
        ${off ? `<span class="discount">${off}% OFF</span>` : ""}
        <img data-src="${defaultSrc}" data-srcset="${srcset}" sizes="(max-width: 600px) 100vw, 33vw" alt="${p.name}" width="600" height="600" loading="lazy" itemprop="image" />
      </figure>
      <h3 class="product-title"><a href="#" tabindex="-1" itemprop="name">${p.name}</a></h3>
      <div class="rating" aria-label="Avaliação: ${p.rating} de 5">
        <span itemprop="aggregateRating" itemscope itemtype="https://schema.org/AggregateRating">
          ${renderStars(p.rating)}
          <meta itemprop="ratingValue" content="${p.rating}">
          <meta itemprop="reviewCount" content="${p.reviews}">
        </span>
        <span class="reviews">(${p.reviews})</span>
      </div>
      <div class="prices" itemprop="offers" itemscope itemtype="https://schema.org/Offer">
        <meta itemprop="priceCurrency" content="BRL" />
        <span class="old-price">${p.oldPrice ? currency(p.oldPrice) : ""}</span>
        <span class="new-price" itemprop="price">${currency(p.price)}</span>
        <link itemprop="availability" href="https://schema.org/${p.stock > 0 ? 'InStock' : 'OutOfStock'}" />
      </div>
      <div class="card-actions">
        <button class="btn primary add-to-cart" data-id="${p.id}" aria-label="Adicionar ${p.name} ao carrinho">Adicionar</button>
        <button class="btn ghost quick-view" data-id="${p.id}" aria-label="Visualização rápida de ${p.name}">Visualizar</button>
      </div>
    `;
    frag.appendChild(card);
  });
  grid.appendChild(frag);
  setupLazyLoading();
}

// ----------------------------- Lazy loading ------------------------------
let observer;
function setupLazyLoading() {
  const imgs = $$("img[data-src]");
  if (observer) observer.disconnect();
  if ("IntersectionObserver" in window) {
    observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            const img = entry.target;
            // Atribui srcset antes do src, se definido
            if (img.dataset.srcset) {
              img.srcset = img.dataset.srcset;
              img.removeAttribute('data-srcset');
            }
            img.src = img.dataset.src;
            img.onload = () => img.classList.add("loaded");
            img.removeAttribute("data-src");
            observer.unobserve(img);
          }
        });
      },
      { rootMargin: "200px 0px" }
    );
    imgs.forEach((img) => observer.observe(img));
  } else {
    imgs.forEach((img) => {
      img.src = img.dataset.src;
      img.onload = () => img.classList.add("loaded");
      img.removeAttribute("data-src");
    });
  }
}

// ---------------------------- Quick View (Modal) -------------------------
let lastFocused = null;
function openQuickView(productId) {
  const p = products.find((x) => x.id === productId);
  if (!p) return;
  $("#qvTitle").textContent = p.name;
  $("#qvDesc").textContent = p.description || "";
  $("#qvOldPrice").textContent = p.oldPrice ? currency(p.oldPrice) : "";
  $("#qvNewPrice").textContent = currency(p.price);
  const qvRating = $("#qvRating");
  if (qvRating) {
    qvRating.setAttribute("aria-label", `Avaliação: ${p.rating} de 5`);
    qvRating.innerHTML = `${renderStars(p.rating)} <span class="reviews">(${p.reviews})</span>`;
  }
  const mainImg = $("#qvImage");
  if (mainImg) {
    mainImg.src = p.images[0];
    mainImg.alt = p.name;
  }
  const thumbsContainer = $("#qvThumbs");
  if (thumbsContainer) {
    thumbsContainer.innerHTML = "";
    p.images.forEach((src, idx) => {
      const thumb = document.createElement("img");
      thumb.src = src;
      thumb.alt = `${p.name} ${idx + 1}`;
      if (idx === 0) thumb.classList.add("active");
      thumb.addEventListener("click", () => {
        $$("#qvThumbs img").forEach((t) => t.classList.remove("active"));
        thumb.classList.add("active");
        if (mainImg) mainImg.src = src;
      });
      thumbsContainer.appendChild(thumb);
    });
  }
  const addBtn = $("#qvAddToCart");
  if (addBtn) addBtn.onclick = () => addToCart(p.id);
  const backdrop = $("#quickViewBackdrop");
  if (backdrop) {
    backdrop.classList.remove("hidden");
    backdrop.setAttribute("aria-hidden", "false");
  }
  lastFocused = document.activeElement;
  $("#qvClose")?.focus();
}

function closeQuickView() {
  const backdrop = $("#quickViewBackdrop");
  if (backdrop) {
    backdrop.classList.add("hidden");
    backdrop.setAttribute("aria-hidden", "true");
  }
  if (lastFocused && typeof lastFocused.focus === "function") {
    lastFocused.focus();
  }
}

// Trap de foco simples para modal e drawer
function trapModalFocus(e) {
  const qvOpen = $("#quickViewBackdrop") && !$("#quickViewBackdrop").classList.contains("hidden");
  if (qvOpen) {
    const modal = $("#quickViewBackdrop");
    const focusables = $$("button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])", modal).filter(
      (el) => !el.hasAttribute("disabled")
    );
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.key === "Tab") {
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    } else if (e.key === "Escape") {
      closeQuickView();
    }
  }
  const cartOpen = $("#cartBackdrop") && !$("#cartBackdrop").classList.contains("hidden");
  if (cartOpen) {
    const drawer = $("#cartBackdrop");
    const focusables = $$("button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])", drawer).filter(
      (el) => !el.hasAttribute("disabled")
    );
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.key === "Tab") {
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    } else if (e.key === "Escape") {
      closeCart();
    }
  }
}

// ---------------------------- Carrinho (drawer) ----------------------------
let cartLastFocused = null;
function openCart() {
  const backdrop = $("#cartBackdrop");
  if (!backdrop) return;
  backdrop.classList.remove("hidden");
  backdrop.setAttribute("aria-hidden", "false");
  cartLastFocused = document.activeElement;
  updateCartDrawer();
  $("#cartClose")?.focus();
}
function closeCart() {
  const backdrop = $("#cartBackdrop");
  if (!backdrop) return;
  backdrop.classList.add("hidden");
  backdrop.setAttribute("aria-hidden", "true");
  if (cartLastFocused && typeof cartLastFocused.focus === "function") {
    cartLastFocused.focus();
  }
}
function updateCartDrawer() {
  const itemsContainer = $("#cartItems");
  if (!itemsContainer) return;
  itemsContainer.innerHTML = "";
  const cart = getCart();
  let subtotal = 0;
  cart.forEach((item) => {
    const prod = products.find((p) => p.id === item.id);
    if (!prod) return;
    subtotal += prod.price * item.quantity;
    const li = document.createElement("li");
    li.className = "cart-item";
    li.innerHTML = `
      <img src="${prod.images[0]}" alt="${prod.name}" width="64" height="64" />
      <div class="item-info">
        <span class="item-name">${prod.name}</span>
        <span class="item-price">${currency(prod.price)} x ${item.quantity}</span>
      </div>
      <div class="item-actions">
        <input type="number" min="1" value="${item.quantity}" data-id="${prod.id}" aria-label="Quantidade de ${prod.name}" />
        <button type="button" data-remove="${prod.id}" aria-label="Remover ${prod.name}">✕</button>
      </div>
    `;
    itemsContainer.appendChild(li);
  });
  const subtotalEl = $("#cartSubtotal");
  if (subtotalEl) subtotalEl.textContent = currency(subtotal);
  // Atualiza valor do frete e total
  const shippingEl = document.getElementById('cartShipping');
  if (shippingEl) {
    if (cartShippingCost && cartShippingCost > 0) {
      let details = '';
      if (cartShippingService) {
        details += cartShippingService;
      }
      if (cartShippingPrazo) {
        details += (details ? ' - ' : '') + cartShippingPrazo + ' dias';
      }
      // Exibe valor formatado seguido de detalhes (serviço e prazo)
      shippingEl.textContent = `${currency(cartShippingCost)}${details ? ' (' + details + ')' : ''}`;
    } else {
      shippingEl.textContent = '-';
    }
  }
  const totalEl = document.getElementById('cartTotal');
  if (totalEl) {
    const total = subtotal + (cartShippingCost || 0);
    totalEl.textContent = currency(total);
  }
}

// --------------------------- Busca (debounce) ---------------------------
function handleSearchInput() {
  clearTimeout(searchTimeout);
  searchTimeout = setTimeout(() => {
    searchTerm = $("#search")?.value.trim() || "";
    currentPage = 1;
    renderCatalog();
  }, 250);
}
function handleSearchSubmit(e) {
  e.preventDefault();
  searchTerm = $("#search")?.value.trim() || "";
  currentPage = 1;
  renderCatalog();
}

// --------------------------- Layout e UI ---------------------------
function setLayout(mode) {
  const grid = $("#productGrid");
  if (!grid) return;
  if (mode === "list") {
    grid.style.gridTemplateColumns = "1fr";
    $("#gridView")?.setAttribute("aria-pressed", "false");
    $("#listView")?.setAttribute("aria-pressed", "true");
  } else {
    grid.style.gridTemplateColumns = "";
    $("#gridView")?.setAttribute("aria-pressed", "true");
    $("#listView")?.setAttribute("aria-pressed", "false");
  }
}

// --------------------------- Tema (Dark/Light) ---------------------------
function applyTheme() {
  const saved = localStorage.getItem("queiti_theme");
  const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  const useDark = saved ? saved === "dark" : prefersDark;
  document.documentElement.classList.toggle("dark", useDark);
  const toggleBtn = $("#themeToggle");
  if (toggleBtn) {
    // Muda o ícone e ajusta a aria-label para indicar a ação atual
    toggleBtn.innerHTML = useDark ? "☀" : "🌓";
    // Quando em modo escuro, o botão permitirá ativar tema claro, e vice-versa
    const ariaLabel = useDark ? 'Ativar tema claro' : 'Ativar tema escuro';
    toggleBtn.setAttribute('aria-label', ariaLabel);
      // Indica o estado do botão com aria-pressed para acessibilidade
      toggleBtn.setAttribute('aria-pressed', useDark ? 'true' : 'false');
  }
}
function toggleTheme() {
  const isDark = document.documentElement.classList.toggle("dark");
  localStorage.setItem("queiti_theme", isDark ? "dark" : "light");
  const toggleBtn = $("#themeToggle");
  if (toggleBtn) {
    // Atualiza ícone e aria-label conforme tema atual
    toggleBtn.innerHTML = isDark ? "☀" : "🌓";
    const ariaLabel = isDark ? 'Ativar tema claro' : 'Ativar tema escuro';
    toggleBtn.setAttribute('aria-label', ariaLabel);
    // Define aria-pressed para refletir o estado atual
    toggleBtn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
  }
}

// --------------------------- Render catálogo ---------------------------
function renderCatalog() {
  updateFiltersFromUI();
  const filtered = applyFilters(products);
  const sorted = applySort(filtered);
  const paginated = paginate(sorted);
  renderProducts(paginated);
}

// ---------------------- Formulário de contato ----------------------
function q2InitContactPage() {
  const form = $("#contactForm");
  if (!form) return;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = $("#contactName")?.value.trim();
    const email = $("#contactEmail")?.value.trim();
    const whatsapp = $("#contactWhatsapp")?.value.trim();
    const msg = $("#contactMessage")?.value.trim();
    if (!name || !email || !msg) {
      showToast('Preencha nome, email e mensagem.', 'error');
      return;
    }
    // Prepara payload para a API de contato; whatsapp é opcional
    const payload = { name, email, message: msg };
    if (whatsapp) payload.whatsapp = whatsapp;
    try {
      const res = await fetch('/api/contact', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      // Trata caso de limite de requisições (rate limit)
      if (res.status === 429) {
        showToast('Você excedeu o número de mensagens permitidas. Tente novamente mais tarde.', 'error');
        return;
      }
      if (!res.ok) {
        showToast('Erro ao enviar mensagem. Tente novamente.', 'error');
        return;
      }
      showToast('Mensagem enviada! Em breve entraremos em contato.', 'success');
      form.reset();
    } catch (_err) {
      // Erro de rede ou indisponibilidade da API
      showToast('Falha de conexão com o servidor. Verifique sua rede ou tente mais tarde.', 'error');
    }
  });
}

// ---------------------- Formulário de cadastro ----------------------
function q2InitCadastroPage() {
  const form = $("#cadastroForm");
  if (!form) return;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = $("#cadastroName")?.value.trim();
    const email = $("#cadastroEmail")?.value.trim();
    const password = $("#cadastroPassword")?.value.trim();
    const accept = $("#cadastroTerms")?.checked;
    if (!name || !email || !password) {
      showToast('Preencha todos os campos.', 'error');
      return;
    }
    if (!accept) {
      showToast('É necessário aceitar os termos de uso.', 'error');
      return;
    }
    // Verificação de força da senha: mínimo 8 caracteres, contendo letras maiúsculas, minúsculas e números
    const strong = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/.test(password);
    if (!strong) {
      showToast('A senha deve ter pelo menos 8 caracteres e conter letras maiúsculas, minúsculas e números.', 'error');
      return;
    }
    try {
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, email, password })
      });
      if (res.status === 409) {
        showToast('E‑mail já cadastrado.', 'error');
        return;
      }
      if (res.status === 403) {
        // Registro desativado (ex: produção). Apenas notifica o usuário.
        showToast('Cadastro desativado no momento. Entre em contato para criar uma conta.', 'error');
        return;
      }
      if (!res.ok) {
        // Se o servidor indicar senha fraca ou outro erro
        let errData = null;
        try {
          errData = await res.json();
        } catch (_) {}
        if (errData && errData.error === 'weak password') {
          showToast('A senha fornecida é fraca. Escolha outra.', 'error');
        } else {
          showToast('Erro ao cadastrar. Tente novamente.', 'error');
        }
        return;
      }
      showToast('Cadastro realizado com sucesso!', 'success');
      form.reset();
    } catch (_err) {
      // Falha de rede: apenas informa erro
      showToast('Não foi possível conectar ao servidor. Tente novamente mais tarde.', 'error');
    }
  });
}

// ---------------------- Gerenciador de galeria (Admin) ----------------------
function q2InitAdminPage() {
  const listEl = $("#q2GalleryList");
  if (!listEl) return;
  let gallery = [];
  const msgEl = $("#q2GalleryMsg");
  function msg(t) {
    if (msgEl) {
      msgEl.textContent = t;
      setTimeout(() => { if (msgEl) msgEl.textContent = ""; }, 2000);
    }
  }
  function loadGallery() {
    try {
      gallery = JSON.parse(localStorage.getItem('gallery') || '[]');
      if (!Array.isArray(gallery)) gallery = [];
    } catch (err) {
      gallery = [];
    }
    // Garante propriedades 'active' e 'order' para cada item
    gallery = gallery.map((item, idx) => {
      return {
        id: item.id || Date.now() + Math.random(),
        name: item.name || 'Imagem',
        dataURL: item.dataURL,
        url: item.url,
        active: item.active !== false, // default true
        order: typeof item.order === 'number' ? item.order : idx,
        tags: item.tags || []
      };
    });
    // Ordena pela propriedade order
    gallery.sort((a, b) => a.order - b.order);
  }
  function saveGallery() {
    // Atualiza order sequencialmente antes de salvar
    gallery.forEach((item, index) => {
      item.order = index;
    });
    localStorage.setItem('gallery', JSON.stringify(gallery));
  }
  function renderGallery() {
    listEl.innerHTML = '';
    // Ordena novamente por precaução
    gallery.sort((a, b) => a.order - b.order);
    gallery.forEach((imgObj, idx) => {
      const li = document.createElement('li');
      li.className = 'q2-gallery-item';
      li.innerHTML = `
        <img src="${imgObj.dataURL || imgObj.url || ''}" alt="Imagem ${idx + 1}" />
        <span class="q2-gallery-name">${imgObj.name || 'Imagem'}</span>
        <label class="v3-gallery-active-toggle">
          <input type="checkbox" ${imgObj.active ? 'checked' : ''} aria-label="Ativar ou desativar imagem" /> Mostrar na Home
        </label>
        <div class="q2-gallery-actions">
          <button type="button" class="q2-gallery-up" aria-label="Subir imagem">↑</button>
          <button type="button" class="q2-gallery-down" aria-label="Descer imagem">↓</button>
          <button type="button" class="q2-gallery-delete" aria-label="Excluir imagem">✕</button>
        </div>
      `;
      const upBtn = li.querySelector('.q2-gallery-up');
      const downBtn = li.querySelector('.q2-gallery-down');
      const delBtn = li.querySelector('.q2-gallery-delete');
      const toggle = li.querySelector('input[type="checkbox"]');
      // Subir
      upBtn.addEventListener('click', () => {
        if (idx > 0) {
          [gallery[idx - 1], gallery[idx]] = [gallery[idx], gallery[idx - 1]];
          saveGallery();
          renderGallery();
          msg('Ordem atualizada');
        }
      });
      // Descer
      downBtn.addEventListener('click', () => {
        if (idx < gallery.length - 1) {
          [gallery[idx], gallery[idx + 1]] = [gallery[idx + 1], gallery[idx]];
          saveGallery();
          renderGallery();
          msg('Ordem atualizada');
        }
      });
      // Excluir
      delBtn.addEventListener('click', () => {
        if (confirm('Remover esta imagem?')) {
          gallery.splice(idx, 1);
          saveGallery();
          renderGallery();
          msg('Imagem removida');
        }
      });
      // Ativar/desativar
      toggle.addEventListener('change', () => {
        gallery[idx].active = toggle.checked;
        saveGallery();
        msg(toggle.checked ? 'Imagem ativada' : 'Imagem desativada');
      });
      listEl.appendChild(li);
    });
  }
  loadGallery();
  renderGallery();
  // Adicionar imagens
  const fileInput = $("#q2FileInput");
  if (fileInput) {
    fileInput.addEventListener('change', async (e) => {
      const files = Array.from(e.target.files || []);
      if (!files.length) return;
      for (const file of files) {
        // Converte arquivo para DataURL
        const dataURL = await new Promise((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(reader.result);
          reader.onerror = reject;
          reader.readAsDataURL(file);
        });
        try {
          // Tenta enviar para o servidor (apenas se admin/logado)
          const url = await v3UploadImageToServer(dataURL, file.name);
          gallery.push({ id: Date.now() + Math.random(), name: file.name, url, active: true });
        } catch (err) {
          // Fallback: salva apenas localmente
          gallery.push({ id: Date.now() + Math.random(), name: file.name, dataURL: dataURL, active: true });
        }
      }
      saveGallery();
      renderGallery();
      msg('Imagens adicionadas');
      fileInput.value = '';
    });
  }
  // Exportar JSON
  const btnExport = $("#q2ExportJson");
  if (btnExport) {
    btnExport.addEventListener('click', () => {
      const dataStr = JSON.stringify(gallery, null, 2);
      const blob = new Blob([dataStr], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'gallery.json';
      a.click();
      URL.revokeObjectURL(url);
    });
  }
  // Importar JSON
  const importInput = $("#q2ImportInput");
  const btnImport = $("#q2ImportJson");
  if (btnImport && importInput) {
    btnImport.addEventListener('click', () => {
      importInput.click();
    });
    importInput.addEventListener('change', () => {
      const file = importInput.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        try {
          const arr = JSON.parse(reader.result);
          if (Array.isArray(arr)) {
            gallery = arr;
            saveGallery();
            renderGallery();
            msg('Importado com sucesso');
          } else {
            msg('JSON inválido');
          }
        } catch (err) {
          msg('Erro ao importar');
        }
        importInput.value = '';
      };
      reader.readAsText(file);
    });
  }
  // Limpar tudo
  const btnClear = $("#q2ClearGallery");
  if (btnClear) {
    btnClear.addEventListener('click', () => {
      if (confirm('Tem certeza que deseja remover todas as imagens?')) {
        gallery = [];
        saveGallery();
        renderGallery();
        msg('Galeria limpa');
      }
    });
  }
}

// ---------------------- Fórum Sandrinha's ----------------------
// Chave de armazenamento local para tópicos do fórum
const Q2_FORUM_KEY = 'q2.forum.topics';

// Carrega os tópicos do localStorage. Retorna array vazio se nada encontrado ou em caso de erro.
function q2ForumLoadTopics() {
  try {
    const raw = localStorage.getItem(Q2_FORUM_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) return parsed;
    }
  } catch (_e) {}
  return [];
}

// Salva os tópicos no localStorage. Engole erros para ambientes onde localStorage não está disponível.
function q2ForumSaveTopics(topics) {
  try {
    localStorage.setItem(Q2_FORUM_KEY, JSON.stringify(topics));
  } catch (_e) {}
}

// Formata data/hora no padrão brasileiro curto
function q2ForumFormatDate(dateStr) {
  try {
    const opts = { dateStyle: 'short', timeStyle: 'short' };
    return new Intl.DateTimeFormat('pt-BR', opts).format(new Date(dateStr));
  } catch (_e) {
    return dateStr;
  }
}

/**
 * Inicializa a página de fórum (antiga seção de contato).
 * Carrega dados, define event listeners e controla exibição das seções.
 */
function q2InitForumPage() {
  const listEl = document.getElementById('forumTopics');
  if (!listEl) return; // não está na página do fórum
  // Elementos
  const alertEl = document.getElementById('forumAlert');
  const categorySelect = document.getElementById('forumCategory');
  const searchInput = document.getElementById('forumSearch');
  const newBtn = document.getElementById('forumNewBtn');
  const newTopicDiv = document.getElementById('forumNewTopic');
  const newForm = document.getElementById('forumNewForm');
  const cancelBtn = document.getElementById('forumCancelBtn');
  const topicView = document.getElementById('forumTopicView');

  let auth = null;
  let topics = [];

  // Carrega estado de autenticação e depois configura página
  (async () => {
    try {
      auth = await v3FetchAuthState();
    } catch (_e) {
      auth = null;
    }
    initForum();
  })();

  function initForum() {
    // Carrega tópicos do storage
    topics = q2ForumLoadTopics();
    // Seed inicial se vazio
    if (!Array.isArray(topics) || topics.length === 0) {
      topics = [
        {
          id: Date.now(),
          title: 'Bem-vindo ao Fórum!',
          content: 'Este é o nosso espaço para discutir dúvidas e compartilhar tutoriais. Crie tópicos nas categorias Dúvidas ou Tutoriais e participe da comunidade.',
          category: 'duvidas',
          authorId: null,
          authorName: 'Sistema',
          createdAt: new Date().toISOString(),
          pinned: true,
          resolved: false,
          acceptedCommentId: null,
          comments: []
        }
      ];
      q2ForumSaveTopics(topics);
    }
    // Define mensagem de alerta padrão se o elemento existir
    if (alertEl) {
      alertEl.innerHTML = '<strong>Aviso:</strong> Seja cordial nas discussões e reporte conteúdos impróprios.';
    }
    // Configura botão novo tópico de acordo com login
    if (!auth || !auth.user) {
      newBtn.disabled = true;
      newBtn.title = 'Faça login para criar tópicos';
    }
    // Renderiza lista inicial
    renderList();
    // Eventos
    categorySelect?.addEventListener('change', renderList);
    searchInput?.addEventListener('input', renderList);
    newBtn?.addEventListener('click', () => {
      if (!auth || !auth.user) {
        showToast('Faça login para criar tópicos.', 'error');
        return;
      }
      // Mostra formulário de novo tópico
      listEl.style.display = 'none';
      newTopicDiv.style.display = 'block';
      topicView.style.display = 'none';
      newBtn.style.display = 'none';
      categorySelect.disabled = true;
      searchInput.disabled = true;
    });
    cancelBtn?.addEventListener('click', () => {
      // Volta para lista
      newTopicDiv.style.display = 'none';
      listEl.style.display = '';
      topicView.style.display = 'none';
      newBtn.style.display = '';
      categorySelect.disabled = false;
      searchInput.disabled = false;
      newForm.reset();
    });
    newForm?.addEventListener('submit', (e) => {
      e.preventDefault();
      const titleInput = document.getElementById('forumNewTitle');
      const catSelect = document.getElementById('forumNewCategory');
      const contentInput = document.getElementById('forumNewContent');
      // Sanitize inputs to prevent HTML injection/XSS
      const rawTitle = titleInput?.value.trim() || '';
      const rawCategory = catSelect?.value || '';
      const rawContent = contentInput?.value.trim() || '';
      const title = sanitizeHtml(rawTitle);
      const category = rawCategory;
      const content = sanitizeHtml(rawContent);
      if (!title || !category || !content) {
        showToast('Preencha título, categoria e conteúdo.', 'error');
        return;
      }
      const newTopic = {
        id: Date.now() + Math.random(),
        title,
        content,
        category,
        authorId: auth && auth.user ? auth.user.id : null,
        authorName: auth && auth.user ? auth.user.name : 'Anônimo',
        createdAt: new Date().toISOString(),
        pinned: false,
        resolved: false,
        acceptedCommentId: null,
        comments: []
      };
      topics.push(newTopic);
      q2ForumSaveTopics(topics);
      showToast('Tópico criado!', 'success');
      // Reseta e volta para lista
      newForm.reset();
      newTopicDiv.style.display = 'none';
      listEl.style.display = '';
      topicView.style.display = 'none';
      newBtn.style.display = '';
      categorySelect.disabled = false;
      searchInput.disabled = false;
      renderList();
    });

    // Se houver parâmetro ?topicId na URL, abra o tópico correspondente após carregar a lista
    try {
      const params = new URLSearchParams(window.location.search);
      const idParam = params.get('topicId');
      if (idParam) {
        openTopic(idParam);
        // Remove o parâmetro da URL para evitar reabertura em futuros renderList
        params.delete('topicId');
        const newUrl = location.pathname + (params.toString() ? '?' + params.toString() : '') + location.hash;
        history.replaceState({}, '', newUrl);
      }
    } catch (_e) {
      // ignora erros silenciosamente
    }
  }

  // Renderiza a lista de tópicos conforme filtro de categoria e busca
  function renderList() {
    const selectedCat = categorySelect?.value || '';
    const query = (searchInput?.value || '').toLowerCase();
    // Limpa lista
    listEl.innerHTML = '';
    // Filtra
    const visible = topics.filter((t) => {
      const matchCat = !selectedCat || t.category === selectedCat;
      const matchQuery = !query || t.title.toLowerCase().includes(query) || t.content.toLowerCase().includes(query);
      return matchCat && matchQuery;
    }).sort((a,b) => {
      if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
      // Mais recentes primeiro
      return new Date(b.createdAt) - new Date(a.createdAt);
    });
    if (visible.length === 0) {
      const none = document.createElement('p');
      none.textContent = 'Nenhum tópico encontrado.';
      listEl.appendChild(none);
      return;
    }
    visible.forEach((topic) => {
      const item = document.createElement('div');
      item.className = 'forum-topic';
      item.setAttribute('data-id', topic.id);
      let badges = '';
      if (topic.pinned) badges += '<span class="forum-badge pinned" title="Fixado">📌</span>';
      if (topic.resolved) badges += '<span class="forum-badge resolved" title="Resolvido">✔️</span>';
      const catName = topic.category === 'duvidas' ? 'Dúvidas' : 'Tutoriais';
      item.innerHTML = `
        <h3>${topic.title}</h3>
        <p class="forum-meta">${badges}<span class="forum-author">${topic.authorName || 'Anônimo'}</span> • ${q2ForumFormatDate(topic.createdAt)} • <span class="forum-category">${catName}</span> • ${topic.comments.length} comentário${topic.comments.length === 1 ? '' : 's'}</p>
      `;
      item.addEventListener('click', () => openTopic(topic.id));
      listEl.appendChild(item);
    });
  }

  // Abre a visualização de um tópico
  function openTopic(id) {
    const topic = topics.find((t) => String(t.id) === String(id));
    if (!topic) return;
    // Altera visibilidade
    listEl.style.display = 'none';
    newTopicDiv.style.display = 'none';
    topicView.style.display = 'block';
    newBtn.style.display = '';
    categorySelect.disabled = false;
    searchInput.disabled = false;
    // Helper para salvar e recarregar
    function refresh() {
      q2ForumSaveTopics(topics);
      openTopic(id);
    }
    // Limpa container
    topicView.innerHTML = '';
    // Cabeçalho
    const headerDiv = document.createElement('div');
    headerDiv.className = 'forum-topic-header';
    let badges = '';
    if (topic.pinned) badges += '<span class="forum-badge pinned" title="Fixado">📌</span>';
    if (topic.resolved) badges += '<span class="forum-badge resolved" title="Resolvido">✔️</span>';
    const catName = topic.category === 'duvidas' ? 'Dúvidas' : 'Tutoriais';
    // Sanitize título e autor antes de injetar no DOM
    headerDiv.innerHTML = `
      <button class="btn outline forum-back-btn" aria-label="Voltar">&larr; Voltar</button>
      <h2>${badges} ${sanitizeHtml(topic.title)}</h2>
      <p class="forum-meta"><span class="forum-author">${sanitizeHtml(topic.authorName || 'Anônimo')}</span> • ${q2ForumFormatDate(topic.createdAt)} • <span class="forum-category">${catName}</span></p>
    `;
    topicView.appendChild(headerDiv);
    headerDiv.querySelector('.forum-back-btn')?.addEventListener('click', () => {
      topicView.style.display = 'none';
      listEl.style.display = '';
      newBtn.style.display = '';
      newTopicDiv.style.display = 'none';
    });
    // Conteúdo principal
    const contentDiv = document.createElement('div');
    contentDiv.className = 'forum-topic-content';
    // Substitui quebras de linha por <br/> após sanitizar
    const safeContent = sanitizeHtml(topic.content).replace(/\n/g, '<br/>');
    contentDiv.innerHTML = `<p>${safeContent}</p>`;
    topicView.appendChild(contentDiv);
    // Ações de moderação
    if (auth && auth.user && (auth.role === 'admin' || auth.user.id === topic.authorId)) {
      const actionsDiv = document.createElement('div');
      actionsDiv.className = 'forum-topic-actions';
      // Fixar
      const pinBtn = document.createElement('button');
      pinBtn.className = 'btn outline';
      pinBtn.textContent = topic.pinned ? 'Desafixar' : 'Fixar';
      pinBtn.addEventListener('click', () => {
        topic.pinned = !topic.pinned;
        refresh();
      });
      actionsDiv.appendChild(pinBtn);
      // Marcar resolvido
      const resBtn = document.createElement('button');
      resBtn.className = 'btn outline';
      resBtn.textContent = topic.resolved ? 'Reabrir' : 'Marcar como Resolvido';
      resBtn.addEventListener('click', () => {
        topic.resolved = !topic.resolved;
        if (!topic.resolved) {
          topic.acceptedCommentId = null;
        }
        refresh();
      });
      actionsDiv.appendChild(resBtn);
      // Excluir
      const delBtn = document.createElement('button');
      delBtn.className = 'btn outline danger';
      delBtn.textContent = 'Excluir Tópico';
      delBtn.addEventListener('click', () => {
        if (!confirm('Deseja realmente excluir este tópico?')) return;
        topics = topics.filter((t) => t.id !== topic.id);
        q2ForumSaveTopics(topics);
        showToast('Tópico excluído.', 'success');
        topicView.style.display = 'none';
        listEl.style.display = '';
        newBtn.style.display = '';
        newTopicDiv.style.display = 'none';
        renderList();
      });
      actionsDiv.appendChild(delBtn);
      topicView.appendChild(actionsDiv);
    }
    // Seção de comentários
    const commentsSection = document.createElement('div');
    commentsSection.className = 'forum-comments-section';
    const title = document.createElement('h3');
    title.textContent = 'Comentários';
    commentsSection.appendChild(title);
    const container = document.createElement('div');
    container.className = 'forum-comments-container';
    // Ordena comentários: solução em primeiro, depois maior pontuação
    topic.comments.sort((a,b) => {
      if (topic.acceptedCommentId) {
        if (a.id === topic.acceptedCommentId) return -1;
        if (b.id === topic.acceptedCommentId) return 1;
      }
      if (b.votes !== a.votes) return b.votes - a.votes;
      return new Date(a.createdAt) - new Date(b.createdAt);
    }).forEach((comment) => {
      const cd = document.createElement('div');
      cd.className = 'forum-comment';
      if (topic.acceptedCommentId && comment.id === topic.acceptedCommentId) cd.classList.add('accepted');
      const header = document.createElement('div');
      header.className = 'forum-comment-header';
      header.innerHTML = `<span class="forum-comment-author">${comment.authorName || 'Anônimo'}</span> • ${q2ForumFormatDate(comment.createdAt)}`;
      cd.appendChild(header);
      const body = document.createElement('div');
      body.className = 'forum-comment-content';
      body.innerHTML = comment.content.replace(/\n/g, '<br/>');
      cd.appendChild(body);
      // Ações (voto, aceitar, excluir)
      const act = document.createElement('div');
      act.className = 'forum-comment-actions';
      // Votação
      const canVote = auth && auth.user && auth.user.id !== comment.authorId;
      const userVote = canVote ? (comment.voters && comment.voters[auth.user.id]) || 0 : 0;
      // Botão up
      const upBtn = document.createElement('button');
      upBtn.className = 'forum-vote-btn up' + (userVote === 1 ? ' active' : '');
      upBtn.textContent = '▲';
      upBtn.setAttribute('aria-label', 'Curtir');
      upBtn.addEventListener('click', () => {
        if (!auth || !auth.user) {
          showToast('Faça login para votar.', 'error');
          return;
        }
        if (comment.authorId === auth.user.id) {
          showToast('Você não pode votar no próprio comentário.', 'error');
          return;
        }
        const current = comment.voters && comment.voters[auth.user.id] ? comment.voters[auth.user.id] : 0;
        if (current === 1) {
          comment.votes -= 1;
          delete comment.voters[auth.user.id];
        } else {
          if (current === -1) {
            comment.votes += 1;
          }
          comment.voters[auth.user.id] = 1;
          comment.votes += 1;
        }
        q2ForumSaveTopics(topics);
        openTopic(id);
      });
      act.appendChild(upBtn);
      // Contador
      const voteCount = document.createElement('span');
      voteCount.className = 'forum-vote-count';
      voteCount.textContent = String(comment.votes);
      act.appendChild(voteCount);
      // Botão down
      const downBtn = document.createElement('button');
      downBtn.className = 'forum-vote-btn down' + (userVote === -1 ? ' active' : '');
      downBtn.textContent = '▼';
      downBtn.setAttribute('aria-label', 'Não curtir');
      downBtn.addEventListener('click', () => {
        if (!auth || !auth.user) {
          showToast('Faça login para votar.', 'error');
          return;
        }
        if (comment.authorId === auth.user.id) {
          showToast('Você não pode votar no próprio comentário.', 'error');
          return;
        }
        const current = comment.voters && comment.voters[auth.user.id] ? comment.voters[auth.user.id] : 0;
        if (current === -1) {
          comment.votes += 1;
          delete comment.voters[auth.user.id];
        } else {
          if (current === 1) {
            comment.votes -= 1;
          }
          comment.voters[auth.user.id] = -1;
          comment.votes -= 1;
        }
        q2ForumSaveTopics(topics);
        openTopic(id);
      });
      act.appendChild(downBtn);
      // Aceitar solução
      if (auth && auth.user && (auth.role === 'admin' || auth.user.id === topic.authorId)) {
        const acceptBtn = document.createElement('button');
        acceptBtn.className = 'forum-accept-btn';
        acceptBtn.textContent = topic.acceptedCommentId && topic.acceptedCommentId === comment.id ? 'Desfazer Solução' : 'Aceitar Solução';
        acceptBtn.addEventListener('click', () => {
          if (topic.acceptedCommentId && topic.acceptedCommentId === comment.id) {
            topic.acceptedCommentId = null;
            topic.resolved = false;
          } else {
            topic.acceptedCommentId = comment.id;
            topic.resolved = true;
          }
          q2ForumSaveTopics(topics);
          openTopic(id);
        });
        act.appendChild(acceptBtn);
      }
      // Excluir comentário
      if (auth && auth.user && (auth.role === 'admin' || auth.user.id === comment.authorId)) {
        const delCmt = document.createElement('button');
        delCmt.className = 'forum-delete-btn';
        delCmt.textContent = 'Excluir';
        delCmt.addEventListener('click', () => {
          if (!confirm('Deseja excluir este comentário?')) return;
          topic.comments = topic.comments.filter((c) => c.id !== comment.id);
          if (topic.acceptedCommentId && topic.acceptedCommentId === comment.id) {
            topic.acceptedCommentId = null;
            topic.resolved = false;
          }
          q2ForumSaveTopics(topics);
          openTopic(id);
        });
        act.appendChild(delCmt);
      }
      cd.appendChild(act);
      container.appendChild(cd);
    });
    commentsSection.appendChild(container);
    topicView.appendChild(commentsSection);
    // Formulário de comentário
    if (auth && auth.user) {
      const cForm = document.createElement('form');
      cForm.className = 'forum-comment-form';
      cForm.innerHTML = `
        <div class="forum-form-group">
          <label for="forumCommentContent">Escreva um comentário</label>
          <textarea id="forumCommentContent" rows="4" required></textarea>
        </div>
        <div class="forum-form-actions">
          <button type="submit" class="btn primary">Enviar</button>
        </div>
      `;
      cForm.addEventListener('submit', (ev) => {
        ev.preventDefault();
        const textarea = cForm.querySelector('textarea');
        const text = textarea.value.trim();
        if (!text) {
          showToast('Digite um comentário.', 'error');
          return;
        }
        const newComment = {
          id: Date.now() + Math.random(),
          topicId: topic.id,
          content: text,
          authorId: auth.user.id,
          authorName: auth.user.name,
          createdAt: new Date().toISOString(),
          votes: 0,
          voters: {}
        };
        topic.comments.push(newComment);
        q2ForumSaveTopics(topics);
        textarea.value = '';
        openTopic(id);
      });
      topicView.appendChild(cForm);
    } else {
      const loginPrompt = document.createElement('p');
      loginPrompt.textContent = 'Faça login para comentar.';
      topicView.appendChild(loginPrompt);
    }
  }
}

// --------------------------- Dashboard (KPI, Gráficos e Tabela) ---------------------------
// Dados de exemplo para o dashboard: cada mês contém estatísticas agregadas.
// Caso a API esteja disponível, esses valores podem ser obtidos do servidor.
const DASHBOARD_MONTH_DATA = [
  /*
    O conjunto abaixo cobre todos os 12 meses do ano de 2025. Ele foi criado
    para permitir comparações de período no dashboard, de modo que sempre
    exista um período anterior com dados a considerar. Os valores são
    fictícios mas seguem uma tendência crescente, permitindo observar
    variações positivas ou negativas entre meses. Cada objeto contém:
      - month: índice do mês (0=Jan, …, 11=Dez)
      - revenue: faturamento em mil reais (float)
      - orders: número de pedidos no mês
      - visits: visitas ao site
      - items: itens vendidos
      - couponOrders: pedidos em que foi aplicado cupom
      - categorySales: quantidade de pedidos por categoria
      - categoryRevenue: faturamento por categoria
      - productRevenue: faturamento por produto
  */
  {
    month: 0, // Jan 2025
    revenue: 650.0,
    orders: 16,
    visits: 300,
    items: 48,
    couponOrders: 3,
    categorySales: { Aquarela: 6, Borboletas: 5, Onça: 2, Unicórnio: 1, Mistas: 1 },
    categoryRevenue: { Aquarela: 140.0, Borboletas: 130.0, Onça: 80.0, Unicórnio: 50.0, Mistas: 45.0 },
    productRevenue: { 'Aquarela Azul': 70.0, 'Borboletas 3D': 80.0, 'Onça Pink': 40.0, 'Unicórnio Rosa': 25.0, 'Mistas Florais': 35.0 }
  },
  {
    month: 1, // Fev 2025
    revenue: 680.0,
    orders: 17,
    visits: 320,
    items: 52,
    couponOrders: 3,
    categorySales: { Aquarela: 7, Borboletas: 5, Onça: 2, Unicórnio: 2, Mistas: 1 },
    categoryRevenue: { Aquarela: 150.0, Borboletas: 135.0, Onça: 90.0, Unicórnio: 60.0, Mistas: 45.0 },
    productRevenue: { 'Aquarela Azul': 75.0, 'Borboletas 3D': 85.0, 'Onça Pink': 45.0, 'Unicórnio Rosa': 30.0, 'Mistas Florais': 45.0 }
  },
  {
    month: 2, // Mar 2025
    revenue: 720.0,
    orders: 18,
    visits: 340,
    items: 55,
    couponOrders: 4,
    categorySales: { Aquarela: 7, Borboletas: 6, Onça: 3, Unicórnio: 2, Mistas: 1 },
    categoryRevenue: { Aquarela: 160.0, Borboletas: 140.0, Onça: 95.0, Unicórnio: 65.0, Mistas: 45.0 },
    productRevenue: { 'Aquarela Azul': 80.0, 'Borboletas 3D': 90.0, 'Onça Pink': 50.0, 'Unicórnio Rosa': 35.0, 'Mistas Florais': 45.0 }
  },
  {
    month: 3, // Abr 2025
    revenue: 780.0,
    orders: 19,
    visits: 360,
    items: 60,
    couponOrders: 4,
    categorySales: { Aquarela: 8, Borboletas: 6, Onça: 3, Unicórnio: 2, Mistas: 2 },
    categoryRevenue: { Aquarela: 170.0, Borboletas: 150.0, Onça: 100.0, Unicórnio: 70.0, Mistas: 55.0 },
    productRevenue: { 'Aquarela Azul': 85.0, 'Borboletas 3D': 95.0, 'Onça Pink': 55.0, 'Unicórnio Rosa': 40.0, 'Mistas Florais': 55.0 }
  },
  {
    month: 4, // Mai 2025
    revenue: 820.0,
    orders: 21,
    visits: 380,
    items: 65,
    couponOrders: 5,
    categorySales: { Aquarela: 8, Borboletas: 7, Onça: 4, Unicórnio: 3, Mistas: 2 },
    categoryRevenue: { Aquarela: 180.0, Borboletas: 160.0, Onça: 100.0, Unicórnio: 75.0, Mistas: 60.0 },
    productRevenue: { 'Aquarela Azul': 90.0, 'Borboletas 3D': 100.0, 'Onça Pink': 60.0, 'Unicórnio Rosa': 45.0, 'Mistas Florais': 60.0 }
  },
  {
    month: 5, // Jun 2025
    revenue: 850.3,
    orders: 20,
    visits: 400,
    items: 65,
    couponOrders: 5,
    categorySales: { Aquarela: 8, Borboletas: 7, Onça: 5, Unicórnio: 0, Mistas: 0 },
    categoryRevenue: { Aquarela: 192.5, Borboletas: 180.2, Onça: 105.3, Unicórnio: 0, Mistas: 0 },
    productRevenue: { 'Aquarela Azul': 75.3, 'Borboletas 3D': 90.0, 'Onça Pink': 45.0 }
  },
  {
    month: 6, // Jul 2025
    revenue: 1020.7,
    orders: 25,
    visits: 450,
    items: 78,
    couponOrders: 6,
    categorySales: { Aquarela: 9, Borboletas: 8, Onça: 4, Unicórnio: 2, Mistas: 2 },
    categoryRevenue: { Aquarela: 220.5, Borboletas: 240.2, Onça: 84.0, Unicórnio: 30.0, Mistas: 35.0 },
    productRevenue: { 'Aquarela Azul': 80.0, 'Borboletas 3D': 110.0, 'Onça Pink': 30.0, 'Unicórnio Rosa': 25.0, 'Mistas Florais': 35.0 }
  },
  {
    month: 7, // Ago 2025
    revenue: 930.4,
    orders: 22,
    visits: 420,
    items: 70,
    couponOrders: 7,
    categorySales: { Aquarela: 7, Borboletas: 6, Onça: 6, Unicórnio: 2, Mistas: 1 },
    categoryRevenue: { Aquarela: 190.0, Borboletas: 165.0, Onça: 180.4, Unicórnio: 32.0, Mistas: 15.0 },
    productRevenue: { 'Aquarela Azul': 60.0, 'Borboletas 3D': 70.0, 'Onça Pink': 60.0, 'Onça Neutra': 40.4, 'Unicórnio Rosa': 25.0, 'Mistas Florais': 15.0 }
  },
  {
    month: 8, // Set 2025
    revenue: 1155.0,
    orders: 30,
    visits: 500,
    items: 90,
    couponOrders: 10,
    categorySales: { Aquarela: 10, Borboletas: 9, Onça: 5, Unicórnio: 4, Mistas: 2 },
    categoryRevenue: { Aquarela: 260.0, Borboletas: 270.0, Onça: 105.0, Unicórnio: 80.0, Mistas: 40.0 },
    productRevenue: { 'Aquarela Azul': 90.0, 'Borboletas 3D': 100.0, 'Onça Pink': 70.0, 'Unicórnio Rosa': 40.0, 'Unicórnio Roxo': 40.0, 'Mistas Florais': 40.0 }
  },
  {
    month: 9, // Out 2025
    revenue: 1320.8,
    orders: 34,
    visits: 550,
    items: 98,
    couponOrders: 9,
    categorySales: { Aquarela: 12, Borboletas: 10, Onça: 5, Unicórnio: 5, Mistas: 2 },
    categoryRevenue: { Aquarela: 300.0, Borboletas: 290.0, Onça: 115.0, Unicórnio: 90.0, Mistas: 45.8 },
    productRevenue: { 'Aquarela Azul': 110.0, 'Borboletas 3D': 120.0, 'Onça Pink': 50.0, 'Onça Neutra': 65.0, 'Unicórnio Rosa': 45.0, 'Unicórnio Roxo': 45.0, 'Mistas Florais': 45.8 }
  },
  {
    month: 10, // Nov 2025
    revenue: 1415.3,
    orders: 36,
    visits: 580,
    items: 105,
    couponOrders: 12,
    categorySales: { Aquarela: 13, Borboletas: 11, Onça: 6, Unicórnio: 4, Mistas: 2 },
    categoryRevenue: { Aquarela: 320.0, Borboletas: 310.0, Onça: 125.0, Unicórnio: 90.0, Mistas: 50.3 },
    productRevenue: { 'Aquarela Azul': 120.0, 'Borboletas 3D': 130.0, 'Onça Pink': 60.0, 'Onça Neutra': 65.0, 'Unicórnio Rosa': 50.0, 'Unicórnio Roxo': 40.0, 'Mistas Florais': 50.3 }
  },
  {
    month: 11, // Dez 2025
    revenue: 1520.6,
    orders: 38,
    visits: 600,
    items: 112,
    couponOrders: 13,
    categorySales: { Aquarela: 14, Borboletas: 12, Onça: 6, Unicórnio: 5, Mistas: 3 },
    categoryRevenue: { Aquarela: 340.0, Borboletas: 330.0, Onça: 130.0, Unicórnio: 110.0, Mistas: 50.6 },
    productRevenue: { 'Aquarela Azul': 130.0, 'Borboletas 3D': 140.0, 'Onça Pink': 65.0, 'Onça Neutra': 70.0, 'Unicórnio Rosa': 55.0, 'Unicórnio Roxo': 50.0, 'Mistas Florais': 50.6 }
  }
];

// Lista de categorias usadas nos gráficos de barras empilhadas
const DASHBOARD_CATEGORIES = ['Aquarela', 'Borboletas', 'Onça', 'Unicórnio', 'Mistas'];

// Nomes dos meses em português abreviados
const MONTH_NAMES = ['Jan', 'Fev', 'Mar', 'Abr', 'Mai', 'Jun', 'Jul', 'Ago', 'Set', 'Out', 'Nov', 'Dez'];

// Retorna o nome abreviado do mês (0-11)
function getMonthName(idx) {
  return MONTH_NAMES[idx] || '';
}

// Agrega os dados do intervalo selecionado (startMonth, endMonth inclusive)
function aggregateDashboardData(startMonth, endMonth) {
  const months = DASHBOARD_MONTH_DATA.filter(item => item.month >= startMonth && item.month <= endMonth);
  const aggregated = {
    revenue: 0,
    orders: 0,
    visits: 0,
    items: 0,
    couponOrders: 0,
    categorySales: {},
    categoryRevenue: {},
    productRevenue: {},
    labels: []
  };
  months.forEach(m => {
    aggregated.revenue += m.revenue;
    aggregated.orders += m.orders;
    aggregated.visits += m.visits;
    aggregated.items += m.items;
    aggregated.couponOrders += m.couponOrders;
    // labels para gráfico
    aggregated.labels.push(getMonthName(m.month));
    // somar categorias
    for (const cat of DASHBOARD_CATEGORIES) {
      if (!aggregated.categorySales[cat]) aggregated.categorySales[cat] = 0;
      if (!aggregated.categoryRevenue[cat]) aggregated.categoryRevenue[cat] = 0;
      aggregated.categorySales[cat] += (m.categorySales[cat] || 0);
      aggregated.categoryRevenue[cat] += (m.categoryRevenue[cat] || 0);
    }
    // somar produtos
    Object.entries(m.productRevenue).forEach(([prod, value]) => {
      if (!aggregated.productRevenue[prod]) aggregated.productRevenue[prod] = 0;
      aggregated.productRevenue[prod] += value;
    });
  });
  return aggregated;
}

// Calcula métricas derivadas: ticket médio, conversão, itens por pedido, taxa de cupom
function computeMetrics(data) {
  const avgTicket = data.orders ? data.revenue / data.orders : 0;
  const conversion = data.visits ? (data.orders / data.visits) : 0;
  const itemsPerOrder = data.orders ? (data.items / data.orders) : 0;
  const couponRate = data.orders ? (data.couponOrders / data.orders) : 0;
  return { avgTicket, conversion, itemsPerOrder, couponRate };
}

// Instâncias globais dos gráficos (para atualizar sem recriar)
let dashboardMainChart = null;
let dashboardCategoryChart = null;

// Renderiza o gráfico combinado (pedidos em barras, receita em linha)
function renderMainChart(ctx, labels, orders, revenue) {
  // Se já existe, destrói para evitar memória acumulada
  if (dashboardMainChart) dashboardMainChart.destroy();
  dashboardMainChart = new Chart(ctx, {
    type: 'bar',
    data: {
      labels,
      datasets: [
        {
          type: 'bar',
          label: 'Pedidos',
          data: orders,
          yAxisID: 'yOrders'
        },
        {
          type: 'line',
          label: 'Receita',
          data: revenue,
          yAxisID: 'yRevenue'
        }
      ]
    },
    options: {
      responsive: true,
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: { display: true },
        tooltip: { mode: 'index', intersect: false, callbacks: { label: (ctx) => {
          const ds = ctx.dataset;
          const value = ctx.parsed.y;
          if (ds.label === 'Receita') return `${ds.label}: R$ ${value.toFixed(2)}`;
          return `${ds.label}: ${value}`;
        } } }
      },
      scales: {
        yOrders: {
          type: 'linear',
          position: 'left',
          title: { display: true, text: 'Pedidos' },
          ticks: { precision: 0 }
        },
        yRevenue: {
          type: 'linear',
          position: 'right',
          title: { display: true, text: 'Receita (R$)' },
          grid: { drawOnChartArea: false },
          ticks: { callback: (v) => `R$ ${v}` }
        }
      }
    }
  });
}

// Renderiza o gráfico de barras empilhadas por categoria
function renderCategoryChart(ctx, labels, categoryData) {
  if (dashboardCategoryChart) dashboardCategoryChart.destroy();
  const datasets = DASHBOARD_CATEGORIES.map(cat => ({
    label: cat,
    data: categoryData.map(item => item[cat] || 0)
  }));
  dashboardCategoryChart = new Chart(ctx, {
    type: 'bar',
    data: { labels, datasets },
    options: {
      responsive: true,
      plugins: {
        tooltip: {
          callbacks: {
            label: (ctx) => {
              const ds = ctx.dataset;
              return `${ds.label}: ${ctx.parsed.y}`;
            }
          }
        },
        legend: { position: 'top' }
      },
      scales: {
        x: { stacked: true },
        y: { stacked: true, ticks: { precision: 0 }, title: { display: true, text: 'Pedidos' } }
      }
    }
  });
}

// Renderiza a tabela de produtos com receitas e percentuais
function renderProductTable(productRevenue, totalRevenue) {
  const tbody = document.getElementById('dashTableBody');
  if (!tbody) return;
  // Converte objeto em array de objetos { name, revenue }
  const rows = Object.entries(productRevenue).map(([name, revenue]) => ({ name, revenue }));
  // Ordenação inicial por receita desc
  rows.sort((a, b) => b.revenue - a.revenue);
  // Preenche o corpo da tabela
  tbody.innerHTML = '';
  rows.forEach(row => {
    const tr = document.createElement('tr');
    const tdName = document.createElement('td');
    tdName.textContent = row.name;
    const tdRevenue = document.createElement('td');
    tdRevenue.textContent = `R$ ${row.revenue.toFixed(2)}`;
    const tdPercent = document.createElement('td');
    const pct = totalRevenue ? (row.revenue / totalRevenue) * 100 : 0;
    tdPercent.textContent = `${pct.toFixed(1)}%`;
    tr.append(tdName, tdRevenue, tdPercent);
    tbody.appendChild(tr);
  });
}

// Atualiza o dashboard completo com base no intervalo selecionado e no período anterior
function updateDashboardView() {
  // Seletores de mês
  const startSel = document.getElementById('dashStartMonth');
  const endSel = document.getElementById('dashEndMonth');
  if (!startSel || !endSel) return;
  let startMonth = parseInt(startSel.value, 10);
  let endMonth = parseInt(endSel.value, 10);
  // Garante que o início seja menor ou igual ao fim
  if (startMonth > endMonth) [startMonth, endMonth] = [endMonth, startMonth];
  // Período atual e anterior (mesmo número de meses imediatamente antes)
  const periodLength = endMonth - startMonth + 1;
  const prevEnd = startMonth - 1;
  const prevStart = Math.max(prevEnd - (periodLength - 1), 0);
  // Agrega dados
  const current = aggregateDashboardData(startMonth, endMonth);
  const previous = prevEnd >= 0 ? aggregateDashboardData(prevStart, prevEnd) : null;
  // Métricas atuais
  const metrics = computeMetrics(current);
  // Métricas anteriores (para delta)
  const prevMetrics = previous ? computeMetrics(previous) : null;
  // Atualiza valores nos cards
  const nf = new Intl.NumberFormat('pt-BR', { style: 'currency', currency: 'BRL' });
  const setValue = (id, value, formatter) => {
    const el = document.getElementById(id);
    if (el) el.textContent = formatter ? formatter(value) : value;
  };
  setValue('dashRevenue', current.revenue, nf.format.bind(nf));
  setValue('dashOrders', current.orders, v => v.toString());
  setValue('dashAvgTicket', metrics.avgTicket, nf.format.bind(nf));
  setValue('dashConversion', metrics.conversion * 100, v => `${v.toFixed(1)}%`);
  setValue('dashItemsPerOrder', metrics.itemsPerOrder, v => v.toFixed(2));
  setValue('dashCouponRate', metrics.couponRate * 100, v => `${v.toFixed(1)}%`);
  // Atualiza deltas: calcula variação percentual em relação ao período anterior
  const updateDelta = (deltaId, currentVal, prevVal) => {
    const el = document.getElementById(deltaId);
    if (!el) return;
    if (!prevVal || prevVal === 0) {
      el.textContent = '';
      el.className = 'delta';
      return;
    }
    const diff = ((currentVal - prevVal) / Math.abs(prevVal)) * 100;
    const prefix = diff >= 0 ? '▲' : '▼';
    const cls = diff >= 0 ? 'delta pos' : 'delta neg';
    el.textContent = `${prefix} ${Math.abs(diff).toFixed(1)}%`;
    el.className = cls;
  };
  if (prevMetrics) {
    updateDelta('dashRevenueDelta', current.revenue, previous.revenue);
    updateDelta('dashOrdersDelta', current.orders, previous.orders);
    updateDelta('dashAvgTicketDelta', metrics.avgTicket, prevMetrics.avgTicket);
    updateDelta('dashConversionDelta', metrics.conversion, prevMetrics.conversion);
    updateDelta('dashItemsPerOrderDelta', metrics.itemsPerOrder, prevMetrics.itemsPerOrder);
    updateDelta('dashCouponRateDelta', metrics.couponRate, prevMetrics.couponRate);
  } else {
    ['dashRevenueDelta','dashOrdersDelta','dashAvgTicketDelta','dashConversionDelta','dashItemsPerOrderDelta','dashCouponRateDelta'].forEach(id => {
      const el = document.getElementById(id);
      if (el) { el.textContent = ''; el.className = 'delta'; }
    });
  }
  // Atualiza gráficos
  const labels = current.labels;
  const ordersData = DASHBOARD_MONTH_DATA.filter(item => item.month >= startMonth && item.month <= endMonth).map(item => item.orders);
  const revenueData = DASHBOARD_MONTH_DATA.filter(item => item.month >= startMonth && item.month <= endMonth).map(item => item.revenue);
  const categoryData = DASHBOARD_MONTH_DATA.filter(item => item.month >= startMonth && item.month <= endMonth).map(item => item.categorySales);
  const ctxMain = document.getElementById('chartMain')?.getContext('2d');
  const ctxCat = document.getElementById('chartCategories')?.getContext('2d');
  if (ctxMain) renderMainChart(ctxMain, labels, ordersData, revenueData);
  if (ctxCat) renderCategoryChart(ctxCat, labels, categoryData);
  // Atualiza tabela de produtos
  renderProductTable(current.productRevenue, current.revenue);
}

// Exporta os dados agregados para CSV
function exportDashboardCSV() {
  const startSel = document.getElementById('dashStartMonth');
  const endSel = document.getElementById('dashEndMonth');
  if (!startSel || !endSel) return;
  let startMonth = parseInt(startSel.value, 10);
  let endMonth = parseInt(endSel.value, 10);
  if (startMonth > endMonth) [startMonth, endMonth] = [endMonth, startMonth];
  const aggregated = aggregateDashboardData(startMonth, endMonth);
  const rows = [['Mês', 'Pedidos', 'Receita', 'Visitas', 'Itens', 'Pedidos c/ cupom']];
  DASHBOARD_MONTH_DATA.filter(item => item.month >= startMonth && item.month <= endMonth).forEach(m => {
    rows.push([getMonthName(m.month), m.orders, m.revenue.toFixed(2), m.visits, m.items, m.couponOrders]);
  });
  // Converte para CSV string
  const csvContent = rows.map(r => r.join(',')).join('\n');
  const blob = new Blob([csvContent], { type: 'text/csv' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'dashboard-data.csv';
  a.click();
  URL.revokeObjectURL(url);
}

// Inicializa a página de dashboard: configura listeners e valores padrões
async function initDashboardPage() {
  // Preenche selects de data com valor padrão (últimos meses disponíveis)
  const startSel = document.getElementById('dashStartMonth');
  const endSel = document.getElementById('dashEndMonth');
  if (startSel && endSel) {
    // Seleciona por padrão o intervalo completo presente nos dados
    startSel.value = String(DASHBOARD_MONTH_DATA[0].month);
    endSel.value = String(DASHBOARD_MONTH_DATA[DASHBOARD_MONTH_DATA.length - 1].month);
    startSel.addEventListener('change', updateDashboardView);
    endSel.addEventListener('change', updateDashboardView);
  }
  // Campo de busca de produtos na tabela
  const searchInput = document.getElementById('dashSearch');
  if (searchInput) {
    searchInput.addEventListener('input', () => {
      const term = searchInput.value.trim().toLowerCase();
      const tbody = document.getElementById('dashTableBody');
      if (!tbody) return;
      Array.from(tbody.children).forEach(tr => {
        const name = tr.children[0].textContent.toLowerCase();
        tr.style.display = name.includes(term) ? '' : 'none';
      });
    });
  }
  // Ordenação por cabeçalhos
  const headers = {
    dashHeaderName: { key: 'name', asc: true },
    dashHeaderRevenue: { key: 'revenue', asc: false },
    dashHeaderPercent: { key: 'percent', asc: false }
  };
  Object.keys(headers).forEach(id => {
    const th = document.getElementById(id);
    if (!th) return;
    th.addEventListener('click', () => {
      // Obtém linhas e valores
      const tbody = document.getElementById('dashTableBody');
      if (!tbody) return;
      const rows = Array.from(tbody.children).map(tr => {
        return {
          el: tr,
          name: tr.children[0].textContent,
          revenue: parseFloat(tr.children[1].textContent.replace(/[^\d,.]/g, '').replace(',', '.')),
          percent: parseFloat(tr.children[2].textContent.replace('%', '').replace(',', '.'))
        };
      });
      const conf = headers[id];
      rows.sort((a, b) => {
        if (a[conf.key] < b[conf.key]) return conf.asc ? -1 : 1;
        if (a[conf.key] > b[conf.key]) return conf.asc ? 1 : -1;
        return 0;
      });
      // Alterna a direção
      conf.asc = !conf.asc;
      // Atualiza indicador visual (não implementado detalhadamente)
      tbody.innerHTML = '';
      rows.forEach(r => tbody.appendChild(r.el));
    });
    th.addEventListener('keypress', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        th.click();
      }
    });
  });
  // Botão de exportação (se existir no HTML futuramente)
  const exportBtn = document.getElementById('dashExportCsv');
  if (exportBtn) exportBtn.addEventListener('click', exportDashboardCSV);
  // Primeira renderização
  updateDashboardView();
}

// --------------------------- Inicialização ---------------------------
document.addEventListener("DOMContentLoaded", () => {
  // Utiliza uma função assíncrona interna para permitir o uso de await
  (async () => {
    // Aplica tema salvo ou preferido
    applyTheme();
    // Atualiza visibilidade de links (Admin, Login, Logout) conforme sessão
    await v3ApplyNav();
    // Guarda caminho atual para decisões de rota
    const path = location.pathname.split('/').pop();
    // Impede acesso à página de admin sem sessão admin
    if (path === 'admin.html') {
      const isAdmin = await v3IsAdminAsync();
      if (!isAdmin) {
        location.href = 'login.html';
        return;
      }
    }
    // Inicializa login, se estiver na página de login
    v3InitLoginPage();
    // Inicializa dashboard, se estiver na página de dashboard
    if (path === 'dashboard.html') {
      await initDashboardPage();
    }
    // Mostra/oculta link do admin conforme flag e host
    const adminNavLink = document.getElementById('q2AdminNavLink');
    if (adminNavLink) {
      const isLocal = location.hostname === 'localhost' || location.hostname === '127.0.0.1' || location.protocol === 'file:';
      if (q2Settings.adminGallery && isLocal) {
        adminNavLink.style.display = '';
      }
    }
    // Tema toggle
    const themeBtn = $("#themeToggle");
    if (themeBtn) {
      themeBtn.style.display = q2Settings.darkModeToggle ? '' : 'none';
      themeBtn.addEventListener('click', toggleTheme);
    }
    // Verifica página de catálogo/home
    const catalogEl = document.getElementById('catalog');
    if (catalogEl) {
      // Antes de carregar os produtos, mostre uma mensagem de carregamento para evitar
      // que o contador exiba "0 produtos" até que o fetch seja concluído. Esta
      // abordagem melhora a experiência de navegação quando o site é acessado
      // diretamente via file:// ou em conexões lentas.
      const productGridEl = document.getElementById('productGrid');
      if (productGridEl) {
        productGridEl.innerHTML = '<p class="loading">Carregando produtos…</p>';
      }
      const resultCountEl = document.getElementById('resultCount');
      if (resultCountEl) {
        resultCountEl.textContent = '…';
      }
      // Carrega produtos dinamicamente do servidor
      await loadProducts();
      // Carrega imagens personalizadas da galeria antes de renderizar produtos
      if (q2Settings.adminGallery) q2LoadCustomGallery();
      // Inicializa filtros e catálogo
      populateTagFilters();
      renderCatalog();
      updateCartCount();

      // Carrega frete salvo (se houver) do localStorage
      const savedShipping = getCartShipping();
      if (savedShipping) {
        cartShippingCost = savedShipping.cost || 0;
        cartShippingService = savedShipping.service || null;
        cartShippingPrazo = savedShipping.prazo || null;
        const cepEl = document.getElementById('cartCep');
        if (cepEl && savedShipping.cep) cepEl.value = savedShipping.cep;
      }
      // Atualiza resumo do carrinho com frete carregado
      updateCartDrawer();
      // Busca
      $("#searchForm")?.addEventListener("submit", handleSearchSubmit);
      $("#search")?.addEventListener("input", handleSearchInput);
      // Clique nos botões dos cards (delegação)
      $("#productGrid")?.addEventListener("click", (e) => {
        const addBtn = e.target.closest(".add-to-cart");
        if (addBtn) {
          const id = parseInt(addBtn.dataset.id, 10);
          addToCart(id);
          return;
        }
        const qvBtn = e.target.closest(".quick-view");
        if (qvBtn) {
          const id = parseInt(qvBtn.dataset.id, 10);
          openQuickView(id);
          return;
        }
      });
      // Modal: fechar por clique no X ou fora
      $("#qvClose")?.addEventListener("click", closeQuickView);
      $("#quickViewBackdrop")?.addEventListener("click", (e) => {
        if (e.target.id === "quickViewBackdrop") closeQuickView();
      });
      document.addEventListener("keydown", trapModalFocus);
      // Filtros: mudanças
      $("#filters")?.addEventListener("change", () => {
        currentPage = 1;
        renderCatalog();
      });
      // Botões colapsar filtros
      $$('.filter-toggle').forEach((btn) => {
        btn.addEventListener('click', () => {
          const targetId = btn.getAttribute('aria-controls');
          const panel = document.getElementById(targetId);
          const expanded = btn.getAttribute('aria-expanded') === 'true';
          btn.setAttribute('aria-expanded', expanded ? 'false' : 'true');
          if (panel) panel.style.display = expanded ? 'none' : 'block';
        });
      });
      // Limpar filtros
      $("#resetFilters")?.addEventListener("click", () => {
        $$('#filterTags input[type="checkbox"]').forEach((cb) => (cb.checked = false));
        const priceMinEl = $("#priceMin");
        const priceMaxEl = $("#priceMax");
        if (priceMinEl) priceMinEl.value = '';
        if (priceMaxEl) priceMaxEl.value = '';
        const ratingInputZero = document.querySelector("input[name='ratingMin'][value='0']");
        if (ratingInputZero) ratingInputZero.checked = true;
        const inStockEl = $("#inStock");
        if (inStockEl) inStockEl.checked = true;
        currentPage = 1;
        renderCatalog();
      });
      // Ordenação
      $("#sortSelect")?.addEventListener("change", (e) => {
        sortOption = e.target.value;
        currentPage = 1;
        renderCatalog();
      });
      // Per page
      $("#perPageSelect")?.addEventListener("change", (e) => {
        perPage = parseInt(e.target.value, 10) || 12;
        currentPage = 1;
        renderCatalog();
      });
      // Layout switch
      $("#gridView")?.addEventListener("click", () => setLayout("grid"));
      $("#listView")?.addEventListener("click", () => setLayout("list"));
      // Carrinho: abrir/fechar
      $("#btnCart")?.addEventListener("click", openCart);
      // Botão móvel do carrinho (flutuante)
      $("#mobileCartBtn")?.addEventListener("click", openCart);
      $("#cartClose")?.addEventListener("click", closeCart);
      $("#cartBackdrop")?.addEventListener("click", (e) => {
        if (e.target.id === "cartBackdrop") closeCart();
      });

      // Filtros (drawer) em telas menores
      const btnFilters = document.getElementById('btnFilters');
      const filtersEl = document.getElementById('filters');
      const filtersBackdrop = document.getElementById('filtersBackdrop');
      if (btnFilters && filtersEl && filtersBackdrop) {
        btnFilters.addEventListener('click', () => {
          filtersEl.classList.add('open');
          filtersBackdrop.classList.remove('hidden');
        });
        filtersBackdrop.addEventListener('click', (e) => {
          if (e.target.id === 'filtersBackdrop') {
            filtersEl.classList.remove('open');
            filtersBackdrop.classList.add('hidden');
          }
        });
      }
      // Actualiza quantidade e remove itens no drawer
      $("#cartItems")?.addEventListener("input", (e) => {
        const input = e.target;
        if (input.type === "number") {
          const id = parseInt(input.dataset.id, 10);
          const qty = parseInt(input.value, 10) || 1;
          updateItemQuantity(id, qty);
        }
      });
      $("#cartItems")?.addEventListener("click", (e) => {
        const btn = e.target.closest("button");
        if (btn && btn.dataset.remove) {
          const id = parseInt(btn.dataset.remove, 10);
          removeFromCart(id);
        }
      });
      // Checkout
      $("#checkoutBtn")?.addEventListener("click", async () => {
        const cart = getCart();
        if (cart.length === 0) {
          showToast('Seu carrinho está vazio.', 'error');
          return;
        }
        // Gera payload com id e quantidade de cada item
        const items = cart.map((item) => ({ id: item.id, quantity: item.quantity }));
        try {
          const res = await fetch('/api/orders', {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ items })
          });
          if (res.status === 401) {
            showToast('Faça login para finalizar a compra.', 'error');
            return;
          }
          if (!res.ok) {
            let msg = 'Erro ao finalizar compra. Tente novamente mais tarde.';
            try {
              const data = await res.json();
              if (data && data.error) {
                msg = data.error;
              }
            } catch (_) {}
            showToast(msg, 'error');
            return;
          }
          const data = await res.json();
          // Prepara mensagem para o WhatsApp com lista de itens e total
          let message = 'Olá! Gostaria de finalizar meu pedido:%0A';
          for (const item of cart) {
            const prod = products.find((p) => p.id === item.id);
            const name = prod ? prod.name : 'Produto';
            message += `${item.quantity}x ${name} - R$ ${(prod ? prod.price.toFixed(2) : '0.00')}%0A`;
          }
          message += `%0ATotal: R$ ${data.total.toFixed(2)}`;
          // Limpa carrinho local e atualiza UI
          setCart([]);
          updateCartUI();
          closeCart();
          showToast('Pedido realizado! Abrindo WhatsApp...', 'success');
          // Abre link do WhatsApp com a mensagem
          const waLink = `https://wa.me/${Q2_WHATSAPP_NUMBER}?text=${message}`;
          window.open(waLink, '_blank');
        } catch (err) {
          showToast('Erro de rede ao finalizar compra.', 'error');
        }
      });

      // Limpar carrinho
      $("#clearCartBtn")?.addEventListener("click", () => {
        // Confirmação antes de esvaziar o carrinho para evitar exclusões acidentais
        const confirmClear = confirm('Tem certeza que deseja esvaziar seu carrinho?');
        if (!confirmClear) return;
        // Restaura estado de frete
        cartShippingCost = 0;
        cartShippingService = null;
        cartShippingPrazo = null;
        setCartShipping(null);
        setCart([]);
        showToast('Carrinho esvaziado.', 'success');
      });
      // Cupom (simples)
      $("#applyCoupon")?.addEventListener("click", () => {
        const code = $("#couponCode")?.value.trim().toUpperCase();
        if (code === "DESCONTO10") {
          const cart = getCart();
          const subtotal = cart.reduce((sum, item) => {
            const prod = products.find((p) => p.id === item.id);
            return sum + (prod ? prod.price * item.quantity : 0);
          }, 0);
          const discounted = subtotal * 0.9;
          const subtotalEl = $("#cartSubtotal");
          if (subtotalEl) subtotalEl.textContent = currency(discounted);
          showToast('Cupom aplicado com sucesso!', 'success');
        } else {
          showToast('Cupom inválido.', 'error');
        }
      });

      // Calculadora de frete na modal de visualização rápida
      const qvCalcBtn = document.getElementById('qvCalcFrete');
      if (qvCalcBtn) {
        qvCalcBtn.addEventListener('click', async () => {
          const cepInput = document.getElementById('qvCep');
          const resultDiv = document.getElementById('qvFreteResult');
          if (!cepInput) return;
          const cep = cepInput.value.replace(/\D/g, '');
          if (!cep || cep.length !== 8) {
            if (resultDiv) resultDiv.textContent = 'CEP inválido';
            return;
          }
          if (resultDiv) resultDiv.textContent = 'Calculando...';
          try {
            const res = await fetch(`/api/frete?cep=${cep}`);
            const data = await res.json();
            if (data && data.error) {
              if (resultDiv) resultDiv.textContent = data.error;
              return;
            }
            const opts = (data && data.options) || [];
            if (!opts.length) {
              if (resultDiv) resultDiv.textContent = 'Sem opções de frete';
              return;
            }
            const texts = opts.map(o => `${o.service}: ${currency(o.price)} em ${o.prazo} dias`);
            if (resultDiv) resultDiv.textContent = texts.join(' | ');
          } catch (err) {
            if (resultDiv) resultDiv.textContent = 'Erro ao calcular frete';
          }
        });
      }
      // Calculadora de frete no carrinho
      const cartCalcBtn = document.getElementById('cartCalcFrete');
      if (cartCalcBtn) {
        cartCalcBtn.addEventListener('click', async () => {
          const cepInput = document.getElementById('cartCep');
          if (!cepInput) return;
          const cep = cepInput.value.replace(/\D/g, '');
          if (!cep || cep.length !== 8) {
            showToast('CEP inválido.', 'error');
            return;
          }
          showToast('Calculando frete...', 'warning');
          try {
            const res = await fetch(`/api/frete?cep=${cep}`);
            const data = await res.json();
            if (data && data.error) {
              showToast(data.error, 'error');
              return;
            }
            const opts = (data && data.options) || [];
            if (!opts.length) {
              showToast('Sem opções de frete.', 'error');
              return;
            }
            // Renderiza opções de frete para seleção
            const optionsContainer = document.getElementById('cartFreteOptions');
            if (optionsContainer) {
              optionsContainer.innerHTML = '';
              opts.forEach((opt, idx) => {
                const id = `freteOpt${idx}`;
                const label = document.createElement('label');
                label.className = 'frete-option';
                label.style.display = 'block';
                // Cria input radio
                const input = document.createElement('input');
                input.type = 'radio';
                input.name = 'freteOption';
                input.id = id;
                input.setAttribute('data-price', opt.price);
                input.setAttribute('data-service', opt.service);
                input.setAttribute('data-prazo', opt.prazo);
                input.value = String(idx);
                if (idx === 0) input.checked = true;
                // Monta texto
                const text = document.createTextNode(` ${opt.service} - ${currency(opt.price)} (${opt.prazo} dias)`);
                // Adiciona ao label
                label.appendChild(input);
                label.appendChild(text);
                optionsContainer.appendChild(label);
              });
              // Handler para mudança de seleção
              optionsContainer.onchange = (e) => {
                const target = e.target;
                if (target && target.name === 'freteOption') {
                  const price = parseFloat(target.getAttribute('data-price'));
                  const service = target.getAttribute('data-service') || null;
                  const prazo = parseInt(target.getAttribute('data-prazo'), 10) || null;
                  cartShippingCost = price;
                  cartShippingService = service;
                  cartShippingPrazo = prazo;
                  setCartShipping({ cost: price, service, prazo, cep });
                  updateCartDrawer();
                }
              };
            }
            // Seleciona a primeira opção por padrão
            const first = opts[0];
            cartShippingCost = first.price;
            cartShippingService = first.service || null;
            cartShippingPrazo = first.prazo || null;
            // Persiste o frete
            setCartShipping({ cost: first.price, service: first.service || null, prazo: first.prazo || null, cep });
            updateCartDrawer();
            showToast(`Frete calculado. Selecione a opção preferida.`, 'success');
          } catch (err) {
            showToast('Erro ao calcular frete.', 'error');
          }
        });
      }
    }
    // --------------------------- Destaque dinâmico da navegação ---------------------------
    // Ajusta o destaque (classe q2-active e aria-current) entre Home e Catálogo
    // conforme o usuário rola a página. O cálculo considera a altura da navegação
    // principal para mudar o foco quando o topo do catálogo sobe acima dela.
    (function initNavHighlight() {
      const nav = document.querySelector('.q2-main-nav');
      const linkHome = nav?.querySelector('a[href$="index.html"], a[href="#"]');
      const linkCatalog = nav?.querySelector('a[href="#catalog"]');
      const catalogSection = document.getElementById('catalog');
      if (!nav || !linkHome || !linkCatalog || !catalogSection) return;
      function updateHighlight() {
        const navHeight = nav.getBoundingClientRect().height;
        const rect = catalogSection.getBoundingClientRect();
        if (rect.top - navHeight <= 0) {
          // Estamos abaixo do topo do catálogo: destaque Catálogo
          linkHome.classList.remove('q2-active');
          linkHome.removeAttribute('aria-current');
          linkCatalog.classList.add('q2-active');
          linkCatalog.setAttribute('aria-current', 'page');
        } else {
          // Estamos acima do catálogo: destaque Home
          linkCatalog.classList.remove('q2-active');
          linkCatalog.removeAttribute('aria-current');
          linkHome.classList.add('q2-active');
          linkHome.setAttribute('aria-current', 'page');
        }
      }
      // Atualiza ao carregar e ao rolar
      updateHighlight();
      window.addEventListener('scroll', updateHighlight);
    })();
    // Página de fórum (antiga seção de contato)
    q2InitForumPage();
    // Página de cadastro
    q2InitCadastroPage();
    // Página de admin/galeria
    if (q2Settings.adminGallery) {
      q2InitAdminPage();
      // Após inicializar a galeria, carrega painel de estatísticas e logs
      if (path === 'admin.html') {
        await initAdminDashboard();
      }
    }

    // Página de perfil
    if (path === 'profile.html') {
      await initProfilePage();
    }
  })();
});

// Vincula botões de alternância de visibilidade de senha após carregamento do DOM.
// Esta lógica é separada do handler principal para simplificar a leitura. Ela
// verifica se os botões existem nas páginas de login e cadastro e alterna o
// tipo de input entre "password" e "text" além de atualizar o texto do
// botão para "Mostrar"/"Ocultar". Mantém a acessibilidade via aria-label.
document.addEventListener('DOMContentLoaded', () => {
  // Alternância para o formulário de login
  const toggleLogin = document.getElementById('toggleLoginPassword');
  if (toggleLogin) {
    toggleLogin.addEventListener('click', () => {
      const passInput = document.getElementById('v3LoginPassword');
      if (!passInput) return;
      const isHidden = passInput.type === 'password';
      passInput.type = isHidden ? 'text' : 'password';
      toggleLogin.textContent = isHidden ? 'Ocultar' : 'Mostrar';
      toggleLogin.setAttribute('aria-label', isHidden ? 'Ocultar senha' : 'Mostrar senha');
    });
  }
  // Alternância para o formulário de cadastro
  const toggleCadastro = document.getElementById('toggleCadastroPassword');
  if (toggleCadastro) {
    toggleCadastro.addEventListener('click', () => {
      const passInput = document.getElementById('cadastroPassword');
      if (!passInput) return;
      const isHidden = passInput.type === 'password';
      passInput.type = isHidden ? 'text' : 'password';
      toggleCadastro.textContent = isHidden ? 'Ocultar' : 'Mostrar';
      toggleCadastro.setAttribute('aria-label', isHidden ? 'Ocultar senha' : 'Mostrar senha');
    });
  }
});

// ------------------------------------------------------------------------------
// Service Worker Registration
//
// Para habilitar o comportamento de PWA e cache offline, registramos o
// service worker quando a página é carregada.  A verificação de suporte
// garante que navegadores antigos não quebrem.  Se o registro falhar, a
// mensagem é registrada no console.
if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker
      .register('sw.js')
      .then(() => {
        console.log('Service worker registrado com sucesso');
      })
      .catch((err) => {
        console.error('Erro ao registrar service worker:', err);
      });
  });
}