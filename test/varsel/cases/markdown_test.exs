# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.MarkdownTest do
  use ExUnit.Case, async: true

  alias Varsel.Cases.Markdown
  alias Varsel.Markdown.CodeBlock

  test "renders HTML" do
    assert Markdown.to_html("Hello `code` **bold**") ==
             "<p>Hello <code>code</code> <strong>bold</strong></p>"
  end

  test "display HTML highlights fenced code blocks; record HTML stays plain" do
    markdown = "```elixir\ndef foo, do: :bar\n```"

    assert Markdown.to_html(markdown) ==
             ~s(<pre><code class="language-elixir">def foo, do: :bar\n</code></pre>)

    display = Markdown.to_display_html(markdown)
    assert display =~ ~s(<pre class="lumis">)
    assert display =~ ~s(<span class="l-keyword-function">def</span>)
    assert Regex.scan(~r/data-line="\d+"/, display) == [[~s(data-line="1")]]
  end

  test "every configured language has its parser installed" do
    assert Lumis.Languages.load(CodeBlock.languages()) == :ok
  end

  test "display HTML leaves code blocks in other languages plain" do
    display = Markdown.to_display_html("```brainfuck\n+++\n```")

    assert display =~ ~s(<code class="language-plaintext")
    refute display =~ ~r/<span class="l-(?!line")/
  end

  test "display HTML puts a copy button on code blocks, published HTML does not" do
    markdown = "```elixir\ndef f, do: 1\n```"

    display = Markdown.to_display_html(markdown)
    assert display =~ ~s(<div class="codebox">)
    assert display =~ ~s(class="copy-button codebox-copy")

    published = Markdown.to_html(markdown)
    refute published =~ "codebox"
    refute published =~ "<button"
  end

  test "display HTML for a controller page binds the copy button through app.js" do
    markdown = "```elixir\ndef f, do: 1\n```"

    live = copy_button(Markdown.to_display_html(markdown))
    assert LazyHTML.attribute(live, "data-clipcode") == []
    assert [_click] = LazyHTML.attribute(live, "phx-click")

    dead = copy_button(Markdown.to_display_html(markdown, button: :dead))
    assert LazyHTML.attribute(dead, "data-clipcode") == [""]
    assert LazyHTML.attribute(dead, "phx-click") == []
  end

  defp copy_button(html), do: html |> LazyHTML.from_fragment() |> LazyHTML.query(".codebox-copy")

  test "a code block gets one copy button however many the markdown asks for" do
    markdown = """
    <button class="copy-button codebox-copy">mine</button>

    ```elixir
    def f, do: 1
    ```
    """

    display = Markdown.to_display_html(markdown)

    assert ~r/<button/ |> Regex.scan(display) |> length() == 1
  end

  test "plain text strips inline formatting and keeps paragraph breaks" do
    markdown = """
    First paragraph with `inline code`.

    Second **bold** paragraph.
    """

    assert Markdown.to_plaintext(markdown) ==
             "First paragraph with inline code.\n\nSecond bold paragraph."
  end

  test "plain text keeps link targets" do
    assert Markdown.to_plaintext("See [the advisory](https://example.com/a).") ==
             "See the advisory (https://example.com/a)."

    assert Markdown.to_plaintext("See https://example.com/a.") == "See https://example.com/a."
  end

  test "plain text renders lists" do
    assert Markdown.to_plaintext("Options:\n\n* one\n* two") == "Options:\n\n* one\n* two"
  end

  test "sanitizes dangerous HTML but keeps safe author HTML" do
    for render <- [&Markdown.to_html/1, &Markdown.to_display_html/1] do
      html = render.("Hi <b>there</b> <script>alert('xss')</script>")
      assert html =~ "<b>there</b>"
      refute html =~ "<script"
      refute html =~ "alert"
    end

    # Event-handler attributes and javascript: URLs are stripped.
    img = "<img src=x onerror=" <> ~s("steal") <> ">"
    assert Markdown.to_html(img) == "<img src=" <> ~s("x") <> ">"

    js_scheme = "javascript" <> ":"
    js_link = "[x]" <> "(" <> js_scheme <> "alert" <> ")"
    refute Markdown.to_html(js_link) =~ js_scheme
  end

  describe "author classes and styles" do
    @sinks %{
      "to_html" => &Markdown.to_html/1,
      "to_display_html" => &Markdown.to_display_html/1,
      "to_comment_html" => &Markdown.to_comment_html/1
    }

    # The sanitizer leaves `class=""` behind when it drops every class.
    defp attributes(html, selector, name) do
      html
      |> LazyHTML.from_fragment()
      |> LazyHTML.query(selector)
      |> LazyHTML.attribute(name)
      |> Enum.reject(&(name == "class" and &1 == ""))
    end

    test "an overlay keeps its content and loses its classes, style and handler" do
      markdown =
        ~S|<div class="fixed inset-0 z-50 bg-base-100" style="color:red" onclick="x()" id="top">| <>
          ~S|overlay <a href="https://evil.example" class="btn" name="go">go</a></div>|

      for {sink, render} <- @sinks do
        html = render.(markdown)

        for name <- ~w(class style onclick id),
            do: assert(attributes(html, "div", name) == [], sink)

        for name <- ~w(class name), do: assert(attributes(html, "a", name) == [], sink)
        assert attributes(html, "a", "href") == ["https://evil.example"], sink
      end
    end

    test "no tag keeps a class or style the author chose" do
      markdown = """
      <span class="fixed inset-0 z-50" style="top:0">s</span>

      <pre class="fixed lumis-x" style="top:0"><code class="fixed language-nope" style="top:0">c</code></pre>

      <img src="https://example.com/a.png" class="fixed" style="top:0" alt="a">

      <details class="fixed" style="top:0"><summary class="fixed">s</summary>d</details>

      <table class="fixed" style="top:0"><tr><td class="fixed" style="top:0">a</td></tr></table>

      <p class="fixed" style="top:0" id="p">p</p>
      """

      for {sink, render} <- @sinks do
        html = render.(markdown)

        for name <- ~w(class style id) do
          assert attributes(html, "span, pre, code, img, details, summary, table, td, p", name) ==
                   [],
                 sink
        end
      end
    end

    test "a class the renderers emit survives only on its own tag" do
      html =
        Markdown.to_comment_html(
          ~S|<p class="mention">p</p><div class="lumis l-line">d</div><pre class="codebox">c</pre>|
        )

      assert attributes(html, "p, div, pre", "class") == []
    end

    test "a fenced code block keeps its language class in the published HTML" do
      html = Markdown.to_html("```python\nx = 1\n```")

      assert attributes(html, "pre > code", "class") == ["language-python"]
    end

    test "a highlighted code block keeps the classes the highlighter emits" do
      for {sink, render} <- Map.take(@sinks, ["to_display_html", "to_comment_html"]) do
        html = render.("```elixir\ndef foo, do: :bar\n```")

        assert attributes(html, "div.codebox > pre", "class") == ["lumis"], sink
        assert attributes(html, "pre > code", "class") == ["language-elixir"], sink
        assert attributes(html, "code > span", "class") == ["l-line"], sink
        assert attributes(html, "code > span", "data-line") == ["1"], sink
        assert "l-keyword-function" in attributes(html, "span.l-line > span", "class"), sink
      end
    end

    test "a mention chip is a comment feature only" do
      markdown = ~S|<span class="mention mention-self">@Jane</span>|

      assert attributes(Markdown.to_display_html(markdown), "span", "class") == []
      assert attributes(Markdown.to_html(markdown), "span", "class") == []
    end
  end

  describe "comment HTML" do
    @jane "0190c0de-0000-7000-8000-00000000000a"

    test "draws a mention as a chip, filled for the viewer it names" do
      body = "Ping [@Jane](mention:#{@jane})"

      assert Markdown.to_comment_html(body) == ~s(<p>Ping <span class="mention">@Jane</span></p>)

      assert Markdown.to_comment_html(body, viewer_id: @jane) ==
               ~s(<p>Ping <span class="mention mention-self">@Jane</span></p>)
    end

    test "escapes the name a mention carries" do
      html = Markdown.to_comment_html("[@<script>x</script>&](mention:#{@jane})")

      assert html == ~s(<p><span class="mention">@x&amp;</span></p>)
    end

    test "turns emoji shortcodes into emoji; case markdown keeps them as text" do
      assert Markdown.to_comment_html(":tada: :+1:") == "<p>🎉 👍</p>"
      assert Markdown.to_display_html(":tada:") == "<p>:tada:</p>"
    end
  end
end
