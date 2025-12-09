// sw.js — Service Worker para PWA e cache offline

const CACHE_NAME = 'site-cache-v1';
// Lista de arquivos essenciais para pré-cache. Inclui páginas HTML, CSS, JS e ícones.
const ASSETS_TO_CACHE = [
  '/',
  '/index.html',
  '/cadastro.html',
  '/contato.html',
  '/admin.html',
  '/login.html',
  '/dashboard.html',
  '/forum.html',
  '/profile.html',
  '/404.html',
  '/500.html',
  '/offline.html',
  '/style.css',
  '/script.js',
  '/meta.js',
  '/manifest.json',
  '/icons/icon-192.png',
  '/icons/icon-512.png'
];

// Instala o service worker e armazena recursos estáticos
self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => {
      return cache.addAll(ASSETS_TO_CACHE);
    }).then(() => self.skipWaiting())
  );
});

// Ativa o service worker removendo caches antigos
self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keyList) => {
      return Promise.all(
        keyList.map((key) => {
          if (key !== CACHE_NAME) {
            return caches.delete(key);
          }
        })
      );
    }).then(() => self.clients.claim())
  );
});

// Intercepta requisições. Serve do cache quando disponível e faz fallback para offline.html em navegação.
self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  event.respondWith(
    caches.match(event.request).then((cached) => {
      // Se existir no cache, retorna imediatamente
      if (cached) return cached;
      // Caso contrário, tenta buscar da rede
      return fetch(event.request)
        .then((response) => {
          // Armazena uma cópia no cache para futuras requisições
          const responseClone = response.clone();
          caches.open(CACHE_NAME).then((cache) => {
            cache.put(event.request, responseClone);
          });
          return response;
        })
        .catch(() => {
          // Se falhar (offline) e for uma navegação (HTML), retorna offline.html
          if (event.request.headers.get('accept') && event.request.headers.get('accept').includes('text/html')) {
            return caches.match('/offline.html');
          }
        });
    })
  );
});