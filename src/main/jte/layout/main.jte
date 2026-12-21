@import gg.jte.Content

@param String title = "Warden"
@param String faviconUrl = null
@param Content head = null
@param Content content

<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    @if(faviconUrl != null && !faviconUrl.isBlank())
        <link rel="icon" href="${faviconUrl}">
    @else
        <link rel="icon" type="image/svg+xml" href="/images/favicon.svg">
    @endif
    <script src="/js/theme.js"></script>
    <link rel="stylesheet" href="/css/main.css">
    <title>${title}</title>
    @if(head != null)
        ${head}
    @endif
</head>
<body class="min-h-screen bg-background text-foreground font-sans">
${content}
</body>
</html>
