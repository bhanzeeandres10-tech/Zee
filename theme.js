(function () {
    const themeToggle = document.getElementById("themeToggle");
    const themeIcon = document.getElementById("themeToggleIcon");
    const root = document.documentElement;

    const applyTheme = (theme) => {
        root.dataset.theme = theme;
        localStorage.setItem("siteTheme", theme);

        if (themeIcon) {
            themeIcon.textContent = theme === "dark" ? "light_mode" : "dark_mode";
        }
    };

    applyTheme(localStorage.getItem("siteTheme") || "light");

    if (!themeToggle) {
        return;
    }

    themeToggle.addEventListener("click", () => {
        const nextTheme = root.dataset.theme === "dark" ? "light" : "dark";
        applyTheme(nextTheme);
    });
}());
