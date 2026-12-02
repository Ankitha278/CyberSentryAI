(() => {
    "use strict";
    document.querySelectorAll(".scan-form").forEach((form) => {
        form.addEventListener("submit", (event) => {
            const button = form.querySelector("button[type='submit']");
            const progress = form.querySelector(".mobile-progress");
            if (!button || !progress) return;
            button.disabled = true;
            progress.classList.add("visible");
        });
    });
})();
