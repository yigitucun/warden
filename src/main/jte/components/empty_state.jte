@import gg.jte.Content

@param String iconName
@param String title
@param String description
@param boolean bordered = true
@param Content action = null

<div class="empty ${bordered ? "border border-dashed bg-card" : "border-0 bg-transparent"}">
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
