import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { TechniqueList } from "./components";

describe("TechniqueList", () => {
  it("links each technique to attack.mitre.org in a new tab", () => {
    render(
      <TechniqueList
        techniques={[
          {
            id: "T1562.008",
            name: "Impair Defenses: Disable or Modify Cloud Logs",
            tactics: ["Defense Evasion"],
            url: "https://attack.mitre.org/techniques/T1562/008/",
          },
        ]}
      />,
    );
    const link = screen.getByRole("link", { name: /T1562.008 Impair Defenses/ });
    expect(link).toHaveAttribute("href", "https://attack.mitre.org/techniques/T1562/008/");
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText("(Defense Evasion)")).toBeInTheDocument();
  });

  it("shows an empty state", () => {
    render(<TechniqueList techniques={[]} />);
    expect(screen.getByText("none mapped")).toBeInTheDocument();
  });
});
