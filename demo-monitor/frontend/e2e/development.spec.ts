import { test, expect } from "@playwright/test";

test("the Vite development proxy preserves the browser origin and creates one sandbox", async ({ page }) => {
  let creations = 0;
  const pageErrors: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("request", (request) => {
    if (request.method() === "POST" && new URL(request.url()).pathname === "/api/sessions") creations++;
  });

  await page.goto("/");
  const composer = page.getByRole("textbox", { name: "Message from Alice" });
  await expect(composer).toBeVisible();
  expect(creations).toBe(1);
  await page.getByLabel("Auto deliver").check();
  await composer.fill("Synthetic development proxy check");
  const pending = page.waitForResponse((response) =>
    response.request().method() === "POST" && new URL(response.url()).pathname === "/api/actions/send",
  );
  await composer.press("Enter");
  const response = await pending;
  expect(response.status()).toBe(200);
  expect((await response.json()).result.received_plaintext).toBe("Synthetic development proxy check");
  await expect(page.getByLabel("Bob chat messages")).toContainText("Synthetic development proxy check");
  expect(pageErrors).toEqual([]);
});
