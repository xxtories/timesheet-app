(() => {
    const nativeFetch = window.fetch.bind(window);
    window.fetch = (input, init = {}) => {
        const request = input instanceof Request ? input : null;
        const url = new URL(request ? request.url : input, window.location.href);
        const method = String(init.method || (request && request.method) || 'GET').toUpperCase();

        if (url.origin === window.location.origin &&
            url.pathname.startsWith('/api/') &&
            !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
            const cookie = document.cookie.split('; ').find(part => part.startsWith('csrfToken='));
            const headers = new Headers(request ? request.headers : undefined);
            new Headers(init.headers || {}).forEach((value, name) => headers.set(name, value));
            if (cookie) headers.set('X-CSRF-Token', decodeURIComponent(cookie.slice('csrfToken='.length)));
            init = { ...init, headers };
        }

        return nativeFetch(input, init);
    };
})();
