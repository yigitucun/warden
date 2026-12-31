@param String name
@param String className = "size-4 shrink-0"
@param String dataIcon = null

@if("logo".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     viewBox="196 150 632 632"
     fill="currentColor"
     aria-hidden="true">
    <path d="M225.587 318.102L323.212 273.4L323.278 625.427C324.056 624.722 324.813 624.007 325.554 623.262C330.864 617.915 336.222 612.629 341.565 607.317C341.567 607.316 343.394 605.481 343.395 605.479C355.343 593.346 367.077 581.01 379.008 568.863C388.686 559.011 398.152 548.956 407.843 539.117C412.341 534.55 416.762 529.918 421.231 525.323C439.329 506.711 457.29 487.968 475.403 469.373C483.686 460.869 491.876 452.274 500.179 443.791C504.217 439.665 508.213 435.447 512.379 431.455C514.413 433.874 516.707 436.017 518.912 438.279C525.765 445.311 532.462 452.508 539.386 459.472C546.146 466.271 552.684 473.269 559.394 480.113C562.855 483.643 566.246 487.254 569.729 490.76C580.014 501.111 589.915 511.839 600.206 522.182C604.147 526.142 607.939 530.233 611.865 534.205C615.994 538.381 619.95 542.713 624.063 546.898C629.792 552.726 635.442 558.633 641.178 564.452C646.608 569.961 651.861 575.634 657.239 581.19C657.241 581.191 657.867 581.83 657.868 581.831C657.869 581.833 658.874 582.837 658.876 582.838C664.56 588.468 669.945 594.398 675.641 600.012C680.491 604.794 685.22 609.706 690.105 614.451C693.812 618.053 697.37 621.81 701.094 625.389L701.303 273.554L798.855 318.073C798.572 385.063 799.009 452.058 798.813 519.049C798.757 538.117 799.028 557.199 798.758 576.264C798.533 592.124 794.639 608.614 788.381 623.141C781.228 639.746 769.483 658.106 757.873 672.341C752.78 678.586 745.725 686.823 739.551 693.111C729.435 703.413 719.122 712.845 708.07 722.031C708.069 722.032 706.967 722.932 706.965 722.933C703.613 725.604 700.239 728.247 696.834 730.851C696.832 730.852 695.334 732.001 695.332 732.003C691.056 735.21 686.718 738.334 682.345 741.407C675.971 735.113 669.665 728.725 663.445 722.279C658.938 717.609 654.305 713.07 649.831 708.37C645.998 704.343 642.046 700.444 638.186 696.447C623.115 680.843 607.918 665.364 592.731 649.873C592.729 649.872 591.65 648.759 591.649 648.757C589.587 646.61 587.565 644.431 585.468 642.316C580.705 637.512 576.052 632.624 571.36 627.753C557.11 612.958 542.938 598.088 528.658 583.322C523.169 577.646 517.767 571.836 512.113 566.326C511.591 566.845 511.067 567.361 510.558 567.892C504.811 573.892 498.963 579.79 493.253 585.826C493.252 585.827 492.215 586.91 492.213 586.911C489.886 589.319 487.547 591.718 485.214 594.121C462.377 617.65 439.783 641.418 416.848 664.853C410.069 671.78 403.401 678.845 396.52 685.668C393.247 688.914 390.134 692.297 386.9 695.577C377.206 705.412 367.631 715.361 357.968 725.226C352.74 730.563 347.438 735.827 342.333 741.282C341.646 740.918 340.987 740.482 340.347 740.041C324.51 729.139 309.625 716.88 295.628 703.698C277.952 687.05 259.652 665.642 247.528 645.138C242.647 636.883 239.577 631.11 235.722 621.966C229.463 607.118 225.684 590.76 225.535 574.62C225.497 570.549 225.567 566.472 225.565 562.401C225.533 492.811 225.617 423.22 225.576 353.63C225.569 341.793 225.726 329.937 225.587 318.102Z"></path>
    <path d="M512.341 189.488L640.322 249.628L640.252 352.361L512.361 290.676C512.359 290.677 512.089 290.82 512.087 290.821C509.135 292.255 506.141 293.649 503.17 295.048C490.704 300.919 478.324 306.971 465.848 312.82C465.846 312.821 464.766 313.333 464.765 313.334C449.147 320.746 433.725 328.566 418.14 336.044C413.117 338.455 408.148 340.984 403.112 343.365C396.812 346.344 390.568 349.465 384.176 352.24L384.163 249.535L512.341 189.488Z"></path>
</svg>
@elseif("google".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="none"
     aria-hidden="true">
    <path fill="#4285F4" d="M23.745 12.27c0-.79-.07-1.54-.19-2.27h-11.3v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"></path>
    <path fill="#34A853" d="M12.255 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96h-3.98v3.09C3.515 21.3 7.565 24 12.255 24z"></path>
    <path fill="#FBBC05" d="M5.525 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62h-3.98a11.86 11.86 0 0 0 0 10.76l3.98-3.09z"></path>
    <path fill="#EA4335" d="M12.255 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C18.205 1.19 15.495 0 12.255 0c-4.69 0-8.74 2.7-10.71 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"></path>
</svg>
@elseif("github".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="currentColor"
     aria-hidden="true">
    <path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"></path>
</svg>
@elseif("microsoft".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="none"
     aria-hidden="true">
    <path fill="#F25022" d="M1 1h10v10H1z"></path>
    <path fill="#7FBA00" d="M13 1h10v10H13z"></path>
    <path fill="#00A4EF" d="M1 13h10v10H1z"></path>
    <path fill="#FFB900" d="M13 13h10v10H13z"></path>
</svg>
@elseif("discord".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="#5865F2"
     aria-hidden="true">
    <path d="M20.317 4.37a19.791 19.791 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.736 19.736 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028c.462-.63.874-1.295 1.226-1.994.021-.041.001-.09-.041-.106a13.107 13.107 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.299 12.299 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.362 1.225 1.993a.076.076 0 0 0 .084.028 19.839 19.839 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.028zM8.02 15.33c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.956-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.956 2.418-2.157 2.418zm7.975 0c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.955-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.946 2.418-2.157 2.418z"></path>
</svg>
@elseif("gitlab".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="none"
     aria-hidden="true">
    <path fill="#E24329" d="M12 23.054l4.418-13.604H7.582L12 23.054z"></path>
    <path fill="#FC6D26" d="M12 23.054L7.582 9.45H1.387L12 23.054zm0 0l4.418-13.604h6.195L12 23.054z"></path>
    <path fill="#FCA326" d="M1.387 9.452L.045 13.587a.924.924 0 0 0 .331 1.023L12 23.054 1.387 9.452zm21.226 0l1.342 4.135a.92.92 0 0 1-.331 1.024L12 23.054l10.613-13.602z"></path>
    <path fill="#E24329" d="M1.387 9.45h6.195L4.918 1.263a.455.455 0 0 0-.867 0L1.387 9.45zm21.226 0h-6.195l2.664-8.187a.455.455 0 0 1 .867 0l2.664 8.187z"></path>
</svg>
@elseif("linkedin".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="#0A66C2"
     aria-hidden="true">
    <path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 0 1-2.063-2.065 2.064 2.064 0 1 1 2.063 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"></path>
</svg>
@elseif("facebook".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="#1877F2"
     aria-hidden="true">
    <path d="M24 12.073c0-6.627-5.373-12-12-12s-12 5.373-12 12c0 5.99 4.388 10.954 10.125 11.854v-8.385H7.078v-3.47h3.047V9.43c0-3.007 1.792-4.669 4.533-4.669 1.312 0 2.686.235 2.686.235v2.953H15.83c-1.491 0-1.956.925-1.956 1.874v2.25h3.328l-.532 3.47h-2.796v8.385C19.612 23.027 24 18.062 24 12.073z"></path>
</svg>
@elseif("x".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="currentColor"
     aria-hidden="true">
    <path d="M18.901 1.153h3.68l-8.04 9.19L24 22.846h-7.406l-5.8-7.584-6.638 7.584H.474l8.6-9.83L0 1.154h7.594l5.243 6.932ZM17.61 20.644h2.039L6.486 3.24H4.298Z"></path>
</svg>
@elseif("resend".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="currentColor"
     aria-hidden="true">
    <path d="M4 3h9.5a5.5 5.5 0 0 1 2.9 10.17L20.5 21h-4.2l-3.6-7H8v7H4V3zm4 3.5V11h5.3a2.25 2.25 0 0 0 0-4.5H8z"></path>
</svg>
@elseif("sendgrid".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="none"
     aria-hidden="true">
    <rect x="2" y="10" width="6.5" height="6.5" rx="0.5" fill="#1A82E2"></rect>
    <rect x="8.5" y="10" width="6.5" height="6.5" rx="0.5" fill="#009DD9"></rect>
    <rect x="8.5" y="3.5" width="6.5" height="6.5" rx="0.5" fill="#1A82E2"></rect>
    <rect x="15" y="3.5" width="6.5" height="6.5" rx="0.5" fill="#00B5E2"></rect>
    <rect x="2" y="16.5" width="6.5" height="6.5" rx="0.5" fill="#009DD9"></rect>
    <rect x="15" y="10" width="6.5" height="6.5" rx="0.5" fill="#009DD9"></rect>
</svg>
@elseif("mailgun".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="none"
     stroke="currentColor"
     stroke-width="2"
     stroke-linecap="round"
     stroke-linejoin="round"
     aria-hidden="true">
    <circle cx="12" cy="12" r="9" stroke="#DC2626"></circle>
    <circle cx="12" cy="12" r="4" stroke="#DC2626"></circle>
    <circle cx="12" cy="12" r="1.5" fill="#DC2626" stroke="none"></circle>
</svg>
@elseif("amazon-ses".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="none"
     stroke="currentColor"
     stroke-width="1.8"
     stroke-linecap="round"
     stroke-linejoin="round"
     aria-hidden="true">
    <path d="M12 2 4 6v12l8 4 8-4V6z" stroke="#EA580C"></path>
    <path d="m7 9 5 3.5L17 9" stroke="#EA580C"></path>
    <path d="M12 12.5V22" stroke="#EA580C" stroke-opacity="0.6"></path>
</svg>
@elseif("cloudflare".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="none"
     aria-hidden="true">
    <path fill="#F38020" d="M6.2 17.5h10.8a3 3 0 0 0 .58-5.94A5 5 0 0 0 7.9 9.7a4.2 4.2 0 0 0-1.7 7.8z"></path>
    <path fill="#FAAE40" d="M18.3 11.75a3 3 0 0 1 3.7 2.9c0 1.58-1.26 2.85-2.85 2.85h-1.4a3.7 3.7 0 0 0 .55-5.75z"></path>
</svg>
@elseif("altcha".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="none"
     stroke="currentColor"
     stroke-width="2"
     stroke-linecap="round"
     stroke-linejoin="round"
     aria-hidden="true">
    <path d="M12 2.5 20 7v10l-8 4.5L4 17V7z"></path>
    <path d="m8.8 12.2 2.2 2.2 4.4-4.6"></path>
</svg>
@elseif("hcaptcha".equals(name))
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="none"
     aria-hidden="true">
    <rect x="3" y="3" width="5.5" height="5.5" rx="1" fill="#00D4BF"></rect>
    <rect x="9.25" y="3" width="5.5" height="5.5" rx="1" fill="#00B8D4"></rect>
    <rect x="15.5" y="3" width="5.5" height="5.5" rx="1" fill="#0097A7"></rect>
    <rect x="3" y="9.25" width="5.5" height="5.5" rx="1" fill="#00B8D4"></rect>
    <rect x="9.25" y="9.25" width="5.5" height="5.5" rx="1" fill="#00838F"></rect>
    <rect x="15.5" y="9.25" width="5.5" height="5.5" rx="1" fill="#0074BF"></rect>
    <rect x="3" y="15.5" width="5.5" height="5.5" rx="1" fill="#0097A7"></rect>
    <rect x="9.25" y="15.5" width="5.5" height="5.5" rx="1" fill="#0074BF"></rect>
    <rect x="15.5" y="15.5" width="5.5" height="5.5" rx="1" fill="#005B9F"></rect>
</svg>
@else
<svg xmlns="http://www.w3.org/2000/svg"
     class="${className}"
     data-icon="${dataIcon}"
     viewBox="0 0 24 24"
     fill="none"
     stroke="currentColor"
     stroke-width="2"
     stroke-linecap="round"
     stroke-linejoin="round"
     aria-hidden="true">
    @if("shield".equals(name))
        <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"></path>
    @elseif("shield-alert".equals(name))
        <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"></path>
        <path d="M12 8v4"></path>
        <path d="M12 16h.01"></path>
    @elseif("shield-check".equals(name))
        <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"></path>
        <path d="m9 12 2 2 4-4"></path>
    @elseif("check".equals(name))
        <path d="M20 6 9 17l-5-5"></path>
    @elseif("ban".equals(name))
        <circle cx="12" cy="12" r="10"></circle>
        <path d="m4.9 4.9 14.2 14.2"></path>
    @elseif("overview".equals(name))
        <rect width="7" height="9" x="3" y="3" rx="1"></rect>
        <rect width="7" height="5" x="14" y="3" rx="1"></rect>
        <rect width="7" height="9" x="14" y="12" rx="1"></rect>
        <rect width="7" height="5" x="3" y="16" rx="1"></rect>
    @elseif("home".equals(name))
        <path d="M15 21v-8a1 1 0 0 0-1-1h-4a1 1 0 0 0-1 1v8"></path>
        <path d="M3 10a2 2 0 0 1 .709-1.528l7-5.999a2 2 0 0 1 2.582 0l7 5.999A2 2 0 0 1 21 10v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"></path>
    @elseif("settings".equals(name))
        <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"></path>
        <circle cx="12" cy="12" r="3"></circle>
    @elseif("realms".equals(name))
        <circle cx="12" cy="12" r="10"></circle>
        <path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path>
        <path d="M2 12h20"></path>
    @elseif("users".equals(name))
        <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"></path>
        <circle cx="9" cy="7" r="4"></circle>
        <path d="M22 21v-2a4 4 0 0 0-3-3.87"></path>
        <path d="M16 3.13a4 4 0 0 1 0 7.75"></path>
    @elseif("groups".equals(name))
        <path d="M2.97 12.92A2 2 0 0 0 2 14.63v3.24a2 2 0 0 0 .97 1.71l3 1.8a2 2 0 0 0 2.06 0L12 19v-5.5l-5-3-4.03 2.42Z"></path>
        <path d="m7 16.5-4.74-2.85"></path>
        <path d="m7 16.5 5-3"></path>
        <path d="M7 16.5v5.17"></path>
        <path d="M12 13.5V19l3.97 2.38a2 2 0 0 0 2.06 0l3-1.8a2 2 0 0 0 .97-1.71v-3.24a2 2 0 0 0-.97-1.71L17 10.5l-5 3Z"></path>
        <path d="m17 16.5-5-3"></path>
        <path d="m17 16.5 4.74-2.85"></path>
        <path d="M17 16.5v5.17"></path>
        <path d="M7.97 4.42A2 2 0 0 0 7 6.13v4.37l5 3 5-3V6.13a2 2 0 0 0-.97-1.71l-3-1.8a2 2 0 0 0-2.06 0l-3 1.8Z"></path>
        <path d="M12 8 7.26 5.15"></path>
        <path d="m12 8 4.74-2.85"></path>
        <path d="M12 13.5V8"></path>
    @elseif("clients".equals(name))
        <rect width="18" height="18" x="3" y="3" rx="2"></rect>
        <path d="M3 9h18"></path>
        <path d="M9 21V9"></path>
    @elseif("keys".equals(name))
        <path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"></path>
        <circle cx="16.5" cy="7.5" r=".5" fill="currentColor"></circle>
    @elseif("panel-left".equals(name))
        <rect width="18" height="18" x="3" y="3" rx="2"></rect>
        <path d="M9 3v18"></path>
    @elseif("plus".equals(name))
        <path d="M5 12h14"></path>
        <path d="M12 5v14"></path>
    @elseif("arrow-left".equals(name))
        <path d="m12 19-7-7 7-7"></path>
        <path d="M19 12H5"></path>
    @elseif("lock".equals(name))
        <rect width="18" height="11" x="3" y="11" rx="2" ry="2"></rect>
        <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
    @elseif("unlock".equals(name))
        <rect width="18" height="11" x="3" y="11" rx="2" ry="2"></rect>
        <path d="M7 11V7a5 5 0 0 1 9.9-1"></path>
    @elseif("copy".equals(name))
        <rect width="14" height="14" x="8" y="8" rx="2" ry="2"></rect>
        <path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"></path>
    @elseif("trash".equals(name))
        <path d="M3 6h18"></path>
        <path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"></path>
        <path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"></path>
    @elseif("refresh-cw".equals(name))
        <path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"></path>
        <path d="M21 3v5h-5"></path>
        <path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"></path>
        <path d="M8 16H3v5"></path>
    @elseif("alert-triangle".equals(name))
        <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"></path>
        <path d="M12 9v4"></path>
        <path d="M12 17h.01"></path>
    @elseif("alert-circle".equals(name))
        <circle cx="12" cy="12" r="10"></circle>
        <line x1="12" x2="12" y1="8" y2="12"></line>
        <line x1="12" x2="12.01" y1="16" y2="16"></line>
    @elseif("check-circle".equals(name))
        <circle cx="12" cy="12" r="10"></circle>
        <path d="m9 12 2 2 4-4"></path>
    @elseif("chevron-down".equals(name))
        <path d="m6 9 6 6 6-6"></path>
    @elseif("chevron-right".equals(name))
        <path d="m9 18 6-6-6-6"></path>
    @elseif("bot".equals(name))
        <path d="M12 8V4H8"></path>
        <rect width="16" height="12" x="4" y="8" rx="2"></rect>
        <path d="M2 14h2"></path>
        <path d="M20 14h2"></path>
        <path d="M15 13v2"></path>
        <path d="M9 13v2"></path>
    @elseif("activity".equals(name))
        <path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"></path>
    @elseif("monitor".equals(name))
        <rect width="20" height="14" x="2" y="3" rx="2"></rect>
        <line x1="8" x2="16" y1="21" y2="21"></line>
        <line x1="12" x2="12" y1="17" y2="21"></line>
    @elseif("log-out".equals(name))
        <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path>
        <polyline points="16 17 21 12 16 7"></polyline>
        <line x1="21" x2="9" y1="12" y2="12"></line>
    @elseif("mail".equals(name))
        <rect width="20" height="16" x="2" y="4" rx="2"></rect>
        <path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"></path>
    @elseif("link-2".equals(name))
        <path d="M9 17H7A5 5 0 0 1 7 7h2"></path>
        <path d="M15 7h2a5 5 0 1 1 0 10h-2"></path>
        <line x1="8" x2="16" y1="12" y2="12"></line>
    @elseif("sun".equals(name))
        <circle cx="12" cy="12" r="4"></circle>
        <path d="M12 2v2"></path>
        <path d="M12 20v2"></path>
        <path d="m4.93 4.93 1.41 1.41"></path>
        <path d="m17.66 17.66 1.41 1.41"></path>
        <path d="M2 12h2"></path>
        <path d="M20 12h2"></path>
        <path d="m6.34 17.66-1.41 1.41"></path>
        <path d="m19.07 4.93-1.41 1.41"></path>
    @elseif("moon".equals(name))
        <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"></path>
    @elseif("more-horizontal".equals(name))
        <circle cx="12" cy="12" r="1"></circle>
        <circle cx="19" cy="12" r="1"></circle>
        <circle cx="5" cy="12" r="1"></circle>
    @elseif("user".equals(name))
        <path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"></path>
        <circle cx="12" cy="7" r="4"></circle>
    @elseif("oidc".equals(name))
        <circle cx="12" cy="12" r="9"></circle>
        <path d="M12 3v18"></path>
        <path d="M3 12h18"></path>
        <path d="M12 7a5 5 0 0 1 0 10"></path>
    @elseif("oauth2".equals(name))
        <rect width="18" height="11" x="3" y="11" rx="2" ry="2"></rect>
        <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
        <circle cx="12" cy="16" r="1"></circle>
    @elseif("circle-user".equals(name))
        <circle cx="12" cy="12" r="10"></circle>
        <circle cx="12" cy="10" r="3"></circle>
        <path d="M7 20.662V19a2 2 0 0 1 2-2h6a2 2 0 0 1 2 2v1.662"></path>
    @elseif("palette".equals(name))
        <circle cx="13.5" cy="6.5" r=".5" fill="currentColor"></circle>
        <circle cx="17.5" cy="10.5" r=".5" fill="currentColor"></circle>
        <circle cx="8.5" cy="7.5" r=".5" fill="currentColor"></circle>
        <circle cx="6.5" cy="12.5" r=".5" fill="currentColor"></circle>
        <path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.555-2.503 5.555-5.554C21.965 6.012 17.461 2 12 2z"></path>
    @elseif("download".equals(name))
        <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
        <polyline points="7 10 12 15 17 10"></polyline>
        <line x1="12" x2="12" y1="15" y2="3"></line>
    @elseif("upload".equals(name))
        <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
        <polyline points="17 8 12 3 7 8"></polyline>
        <line x1="12" x2="12" y1="3" y2="15"></line>
    @elseif("webhook".equals(name))
        <path d="M18 16.98h-5.99c-1.1 0-1.95.94-2.48 1.9A4 4 0 0 1 2 17c.01-.7.2-1.4.57-2"></path>
        <path d="m6 17 3.13-5.78c.53-.97.1-2.18-.5-3.1a4 4 0 1 1 6.89-4.06"></path>
        <path d="m12 6 3.13 5.73C15.66 12.7 16.9 13 18 13a4 4 0 0 1 0 8"></path>
    @elseif("close".equals(name))
        <path d="M18 6 6 18"></path>
        <path d="m6 6 12 12"></path>
    @elseif("info".equals(name))
        <circle cx="12" cy="12" r="10"></circle>
        <path d="M12 16v-4"></path>
        <path d="M12 8h.01"></path>
    @elseif("eye".equals(name))
        <path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"></path>
        <circle cx="12" cy="12" r="3"></circle>
    @elseif("eye-off".equals(name))
        <path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"></path>
        <path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"></path>
        <path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"></path>
        <path d="m2 2 20 20"></path>
    @elseif("minus".equals(name))
        <path d="M5 12h14"></path>
    @elseif("search".equals(name))
        <circle cx="11" cy="11" r="8"></circle>
        <path d="m21 21-4.3-4.3"></path>
    @elseif("loader-circle".equals(name))
        <path d="M21 12a9 9 0 1 1-6.219-8.56"></path>
    @elseif("mail-open".equals(name))
        <path d="M21.2 8.4c.5.38.8.97.8 1.6v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V10a2 2 0 0 1 .8-1.6l8-6a2 2 0 0 1 2.4 0l8 6Z"></path>
        <path d="m22 10-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 10"></path>
    @elseif("key-round".equals(name))
        <path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"></path>
        <circle cx="16.5" cy="7.5" r=".5" fill="currentColor"></circle>
    @elseif("user-check".equals(name))
        <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"></path>
        <circle cx="9" cy="7" r="4"></circle>
        <polyline points="16 11 18 13 22 9"></polyline>
    @elseif("shield-ban".equals(name))
        <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"></path>
        <path d="m4.243 5.21 14.39 12.472"></path>
    @elseif("send".equals(name))
        <path d="M14.536 21.686a.5.5 0 0 0 .937-.024l6.5-19a.496.496 0 0 0-.635-.635l-19 6.5a.5.5 0 0 0-.024.937l7.93 3.18a2 2 0 0 1 1.112 1.11z"></path>
        <path d="m21.854 2.147-10.94 10.939"></path>
    @elseif("rotate-ccw".equals(name))
        <path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"></path>
        <path d="M3 3v5h5"></path>
    @elseif("code".equals(name))
        <polyline points="16 18 22 12 16 6"></polyline>
        <polyline points="8 6 2 12 8 18"></polyline>
    @elseif("file-text".equals(name))
        <path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"></path>
        <path d="M14 2v4a2 2 0 0 0 2 2h4"></path>
        <path d="M10 9H8"></path>
        <path d="M16 13H8"></path>
        <path d="M16 17H8"></path>
    @elseif("braces".equals(name))
        <path d="M8 3H7a2 2 0 0 0-2 2v5a2 2 0 0 1-2 2 2 2 0 0 1 2 2v5c0 1.1.9 2 2 2h1"></path>
        <path d="M16 21h1a2 2 0 0 0 2-2v-5c0-1.1.9-2 2-2a2 2 0 0 1-2-2V5a2 2 0 0 0-2-2h-1"></path>
    @elseif("server".equals(name))
        <rect width="20" height="8" x="2" y="2" rx="2" ry="2"></rect>
        <rect width="20" height="8" x="2" y="14" rx="2" ry="2"></rect>
        <line x1="6" x2="6.01" y1="6" y2="6"></line>
        <line x1="6" x2="6.01" y1="18" y2="18"></line>
    @elseif("smartphone".equals(name))
        <rect width="14" height="20" x="5" y="2" rx="2" ry="2"></rect>
        <path d="M12 18h.01"></path>
    @elseif("app-window".equals(name))
        <rect x="2" y="4" width="20" height="16" rx="2"></rect>
        <path d="M10 4v4"></path>
        <path d="M2 8h20"></path>
        <path d="M6 4v4"></path>
    @elseif("globe".equals(name))
        <circle cx="12" cy="12" r="10"></circle>
        <path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path>
        <path d="M2 12h20"></path>
    @elseif("cpu".equals(name))
        <rect width="16" height="16" x="4" y="4" rx="2"></rect>
        <rect width="6" height="6" x="9" y="9" rx="1"></rect>
        <path d="M15 2v2"></path>
        <path d="M15 20v2"></path>
        <path d="M2 15h2"></path>
        <path d="M2 9h2"></path>
        <path d="M20 15h2"></path>
        <path d="M20 9h2"></path>
        <path d="M9 2v2"></path>
        <path d="M9 20v2"></path>
    @elseif("sliders-horizontal".equals(name))
        <line x1="21" x2="14" y1="4" y2="4"></line>
        <line x1="10" x2="3" y1="4" y2="4"></line>
        <line x1="21" x2="12" y1="12" y2="12"></line>
        <line x1="8" x2="3" y1="12" y2="12"></line>
        <line x1="21" x2="16" y1="20" y2="20"></line>
        <line x1="12" x2="3" y1="20" y2="20"></line>
        <line x1="14" x2="14" y1="2" y2="6"></line>
        <line x1="8" x2="8" y1="10" y2="14"></line>
        <line x1="16" x2="16" y1="18" y2="22"></line>
    @elseif("building-2".equals(name))
        <path d="M6 22V4a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v18Z"></path>
        <path d="M6 12H4a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h2"></path>
        <path d="M18 9h2a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-2"></path>
        <path d="M10 6h4"></path>
        <path d="M10 10h4"></path>
        <path d="M10 14h4"></path>
        <path d="M10 18h4"></path>
    @elseif("tag".equals(name))
        <path d="M12.586 2.586A2 2 0 0 0 11.172 2H4a2 2 0 0 0-2 2v7.172a2 2 0 0 0 .586 1.414l8.704 8.704a2.426 2.426 0 0 0 3.42 0l6.58-6.58a2.426 2.426 0 0 0 0-3.42z"></path>
        <circle cx="7.5" cy="7.5" r=".5" fill="currentColor"></circle>
    @elseif("external-link".equals(name))
        <path d="M15 3h6v6"></path>
        <path d="M10 14 21 3"></path>
        <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path>
    @elseif("user-plus".equals(name))
        <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"></path>
        <circle cx="9" cy="7" r="4"></circle>
        <line x1="19" x2="19" y1="8" y2="14"></line>
        <line x1="22" x2="16" y1="11" y2="11"></line>
    @elseif("circle-help".equals(name))
        <circle cx="12" cy="12" r="10"></circle>
        <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"></path>
        <path d="M12 17h.01"></path>
    @elseif("chevrons-up-down".equals(name))
        <path d="m7 15 5 5 5-5"></path>
        <path d="m7 9 5-5 5 5"></path>
    @elseif("laptop".equals(name))
        <path d="M20 16V7a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v9m16 0H4m16 0 1.28 2.55a1 1 0 0 1-.9 1.45H3.62a1 1 0 0 1-.9-1.45L4 16"></path>
    @elseif("corner-down-left".equals(name))
        <polyline points="9 10 4 15 9 20"></polyline>
        <path d="M20 4v7a4 4 0 0 1-4 4H4"></path>
    @elseif("arrow-left-right".equals(name))
        <path d="M8 3 4 7l4 4"></path>
        <path d="M4 7h16"></path>
        <path d="m16 21 4-4-4-4"></path>
        <path d="M20 17H4"></path>
    @elseif("chevron-left".equals(name))
        <path d="m15 18-6-6 6-6"></path>
    @elseif("type".equals(name))
        <polyline points="4 7 4 4 20 4 20 7"></polyline>
        <line x1="9" x2="15" y1="20" y2="20"></line>
        <line x1="12" x2="12" y1="4" y2="20"></line>
    @elseif("languages".equals(name))
        <path d="m5 8 6 6"></path>
        <path d="m4 14 6-6 2-3"></path>
        <path d="M2 5h12"></path>
        <path d="M7 2h1"></path>
        <path d="m22 22-5-10-5 10"></path>
        <path d="M14 18h6"></path>
    @elseif("square".equals(name))
        <rect width="18" height="18" x="3" y="3" rx="2"></rect>
    @elseif("layout-template".equals(name))
        <rect width="18" height="7" x="3" y="3" rx="1"></rect>
        <rect width="9" height="7" x="3" y="14" rx="1"></rect>
        <rect width="5" height="7" x="16" y="14" rx="1"></rect>
    @elseif("image".equals(name))
        <rect width="18" height="18" x="3" y="3" rx="2" ry="2"></rect>
        <circle cx="9" cy="9" r="2"></circle>
        <path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"></path>
    @elseif("fingerprint".equals(name))
        <path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"></path>
        <path d="M14 13.12c0 2.38 0 6.38-1 8.88"></path>
        <path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"></path>
        <path d="M2 12a10 10 0 0 1 18-6"></path>
        <path d="M2 16h.01"></path>
        <path d="M21.8 16c.2-2 .131-5.354 0-6"></path>
        <path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"></path>
        <path d="M8.65 22c.21-.66.45-1.32.57-2"></path>
        <path d="M9 6.8a6 6 0 0 1 9 5.2v2"></path>
    @endif
</svg>
@endif
