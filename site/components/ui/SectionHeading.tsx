import type { ReactNode } from "react";

/**
 * The one section-headline scale used across the site: Fraunces serif h2 at 4xl/5xl with an
 * optional lede underneath. Spacing to the section's content is owned by the caller.
 */
export default function SectionHeading({
  title,
  lede,
  align = "center",
  icon,
}: {
  title: ReactNode;
  lede?: ReactNode;
  align?: "center" | "left";
  icon?: ReactNode;
}) {
  const centered = align === "center";
  return (
    <>
      <h2
        className={`text-4xl text-fg sm:text-5xl ${
          icon ? `flex items-center gap-3 ${centered ? "justify-center" : ""}` : ""
        }`}
      >
        {icon}
        {title}
      </h2>
      {lede && (
        <p
          className={`mt-5 text-lg leading-relaxed text-fg-secondary ${
            centered ? "mx-auto max-w-2xl" : ""
          }`}
        >
          {lede}
        </p>
      )}
    </>
  );
}
