// Inicia a biblioteca de animações AOS
AOS.init({ 
    duration: 800, 
    once: true,
    offset: 10 // Reduzido para carregar os cards visíveis em telas menores/laptops sem exigir scroll
});

// Força o AOS a recalcular as posições após o carregamento completo (evita cards "invisíveis" devido a imagens ou zoom)
window.addEventListener('load', () => {
    AOS.refresh();
});

// Define o ano atual no rodapé
document.getElementById('current-year').textContent = new Date().getFullYear();

// Constantes para controle do tema
const themeToggleButton = document.getElementById('theme-toggle');
const body = document.body;
const themeKey = 'theme-preference';

/**
 * Aplica um tema (light ou dark) ao body e salva a preferência.
 * @param {string} theme - O tema a ser aplicado ('dark' ou 'light').
 */
const applyTheme = (theme) => {
    if (theme === 'dark') {
        body.classList.add('dark-theme');
    } else {
        body.classList.remove('dark-theme');
    }
    // Salva a preferência do usuário no localStorage
    localStorage.setItem(themeKey, theme);
};

/**
 * Alterna entre o tema claro e escuro.
 */
const toggleTheme = () => {
    const newTheme = body.classList.contains('dark-theme') ? 'light' : 'dark';
    applyTheme(newTheme);
};

// Adiciona o evento de clique ao botão de tema
themeToggleButton.addEventListener('click', toggleTheme);

/**
 * Carrega o tema na inicialização da página.
 * Verifica a preferência salva, depois a preferência do sistema, e usa 'light' como padrão.
 */
const loadTheme = () => {
    const savedTheme = localStorage.getItem(themeKey);
    const systemPrefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;

    if (savedTheme) {
        applyTheme(savedTheme);
    } else if (systemPrefersDark) {
        applyTheme('dark');
    } else {
        applyTheme('light'); // Padrão
    }
};

// Garante que o DOM está carregado antes de executar o script de tema
document.addEventListener('DOMContentLoaded', loadTheme);