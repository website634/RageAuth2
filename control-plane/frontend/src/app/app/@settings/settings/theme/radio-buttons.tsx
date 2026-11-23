import * as RadioGroupPrimitive from "@radix-ui/react-radio-group";
function ThemeRadioItem({
  colors,
  name,
  value
}: {
  colors: {
    color1: string;
    color2: string;
    color3: string;
    color4: string;
    color5: string;
  };
  name: string;
  value: string;
}) {
  return <RadioGroupPrimitive.Item className="cursor-pointer shadow-md data-[state=checked]:-translate-y-1 data-[state=unchecked]:hover:-translate-y-1" value={value}>
      <svg xmlSpace="http://www.w3.org/2000/svg" xmlnsXlink="http://www.w3.org/1999/xlink" width="166" height="77" viewBox="0 0 166 77" fill={colors.color1}>
        <defs>
          <rect id="a" width="164" height="75" rx="3" fill="#FFF"></rect>
        </defs>
        <g fill="none" fill-rule="evenodd">
          <g transform="translate(1 1)">
            <mask id="b" fill="#fff">
              <use xlinkHref="#a"></use>
            </mask>
            <rect x="-.5" y="-.5" width="165" height="76" rx="4" fill={colors.color2}></rect>
            <path fill={colors.color3} mask="url(#b)" d="M0 0h164v30H0z"></path>
            <text mask="url(#b)" font-size="12" fill={colors.color4}>
              <tspan x="7" y="20">
                {name}
              </tspan>
            </text>
            <path d="M11 43a3 3 0 1 0 0-6 3 3 0 0 0 0 6zm0 1a4 4 0 1 1 0-8 4 4 0 0 1 0 8zm11.3-7h47.4l.8.1.4.4.1.8v3.4l-.1.8-.4.4-.8.1H22.3l-.8-.1a1 1 0 0 1-.4-.4l-.1-.8v-3.4l.1-.8.4-.4.8-.1zm58 0h74.4l.8.1.4.4.1.8v3.4l-.1.8-.4.4-.8.1H80.3l-.8-.1a1 1 0 0 1-.4-.4l-.1-.8v-3.4l.1-.8.4-.4.8-.1zm-58 12h23.4l.8.1.4.4.1.8v3.4l-.1.8-.4.4-.8.1H22.3l-.8-.1a1 1 0 0 1-.4-.4l-.1-.8v-3.4l.1-.8.4-.4.8-.1zm34 0h62.4l.8.1.4.4.1.8v3.4l-.1.8-.4.4-.8.1H56.3l-.8-.1a1 1 0 0 1-.4-.4l-.1-.8v-3.4l.1-.8.4-.4.8-.1zM11 56a4 4 0 1 1 0-8 4 4 0 0 1 0 8zm0-1a3 3 0 1 0 0-6 3 3 0 0 0 0 6z" fill={colors.color5} fill-rule="nonzero" mask="url(#b)"></path>
            <rect fill="#8a2cff" mask="url(#b)" x="7" y="62" width="26" height="6" rx="1"></rect>
          </g>
          <RadioGroupPrimitive.Indicator asChild>
            <path d="M149.2 67l-4.1-4.1a.5.5 0 0 0-.7 0c-.2.2-.2.5 0 .7l4.8 4.9 8.5-8.4c.2-.2.2-.6 0-.7a.5.5 0 0 0-.7 0l-7.8 7.7z" fill="#8a2cff"></path>
          </RadioGroupPrimitive.Indicator>
        </g>
      </svg>
    </RadioGroupPrimitive.Item>;
}
export function LightThemeRadioItem() {
  return <ThemeRadioItem colors={{
    color1: "#8a2cff",
    color2: "#fff",
    color3: "#fafafa",
    color4: "#000",
    color5: "#e6e6e6"
  }} name="Light" value="light" />;
}
export function DarkThemeRadioItem() {
  return <ThemeRadioItem colors={{
    color1: "#212121",
    color2: "#1f1f1f",
    color3: "#27272a",
    color4: "#fff",
    color5: "rgba(255, 255, 255, 0.2)"
  }} name="Dark" value="dark" />;
}
