@param String realmName
@param String realmDisplayName
@param String csrfParameterName
@param String csrfToken
@param boolean hasError = false
@param boolean loggedOut = false

@template.layout.main(title = "Sign in - " + realmDisplayName, content = @`
<main class="min-h-screen flex items-center justify-center px-4 py-12">
    <div class="card w-full max-w-sm">
        <header>
            <h2>${realmDisplayName}</h2>
            <p>Sign in to your account</p>
        </header>
        <section class="grid gap-4">
            @if(hasError)
                <div role="alert" class="alert-destructive">
                    <section>Invalid username or password.</section>
                </div>
            @endif
            @if(loggedOut)
                <div role="status" class="alert">
                    <section>You have been signed out.</section>
                </div>
            @endif
            <form method="post" action="/realms/${realmName}/login" class="form grid gap-4">
                <input type="hidden" name="${csrfParameterName}" value="${csrfToken}">
                <div class="grid gap-2">
                    <label for="username" class="label">Username</label>
                    <input id="username" name="username" type="text" class="input" required autocomplete="username" autofocus>
                </div>
                <div class="grid gap-2">
                    <label for="password" class="label">Password</label>
                    <input id="password" name="password" type="password" class="input" required autocomplete="current-password">
                </div>
                <button type="submit" class="btn w-full">Sign in</button>
            </form>
        </section>
    </div>
</main>
`)
