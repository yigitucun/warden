@import gg.jte.Content

@param String iconName
@param String title
@param String description
@param Content action = null

<div class="empty border bg-card">
    <header>
        <figure>
            @template.tag.icon(name = iconName, className = "size-5 shrink-0")
        </figure>
        <h2>${title}</h2>
        <p>${description}</p>
    </header>
    @if(action != null)
        <footer>
            ${action}
        </footer>
    @endif
</div>
