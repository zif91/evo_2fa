<div class="form-group" id="evo-otp-field">
    <label class="text-muted" for="evo-otp">Код из приложения</label>
    <input class="form-control" id="evo-otp" name="evo_otp" type="text"
           inputmode="numeric" autocomplete="one-time-code" required
           pattern="[0-9]{6}" maxlength="6" placeholder="000000" tabindex="3">
</div>
<script>
(() => {
    const field = document.getElementById('evo-otp-field');
    const form = field.closest('form');
    if (!form) return;
    form.action = new URL("?a=0", window.location.href).href;
    const password = form.querySelector('[name="password"]');
    if (password) (password.closest('.form-group') || password).after(field);
    // Evo's AJAX handler sends only hardcoded fields. Keep the native POST.
    form.addEventListener('submit', event => event.stopImmediatePropagation(), true);
})();
</script>
