use anyhow::Result;
use crossterm::{
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind,
        KeyModifiers,
    },
    execute,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Layout, Margin},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap},
};
use std::io::{self, IsTerminal, Stdout};

struct Screen(Terminal<CrosstermBackend<Stdout>>);

impl Screen {
    fn open() -> Result<Self> {
        anyhow::ensure!(
            io::stdin().is_terminal() && io::stdout().is_terminal(),
            "terminal_required"
        );
        terminal::enable_raw_mode()?;
        if let Err(error) = execute!(io::stdout(), EnterAlternateScreen, EnableBracketedPaste) {
            terminal::disable_raw_mode()?;
            return Err(error.into());
        }
        Ok(Self(Terminal::new(CrosstermBackend::new(io::stdout()))?))
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = self.0.show_cursor();
        let _ = terminal::disable_raw_mode();
        let _ = execute!(io::stdout(), DisableBracketedPaste, LeaveAlternateScreen);
    }
}

pub fn display(path: &std::path::Path) -> String {
    path.to_string_lossy()
        .chars()
        .map(|c| if c.is_control() { '�' } else { c })
        .collect()
}

fn draw(
    frame: &mut Frame,
    title: &str,
    description: &str,
    items: &[&str],
    selected: usize,
    input: Option<&str>,
) {
    let area = frame.area().inner(Margin {
        horizontal: 3,
        vertical: 1,
    });
    let description_height = (description.lines().count() as u16 + 1)
        .max(5)
        .min(area.height.saturating_sub(14).max(1));
    let regions = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(description_height),
        Constraint::Min(3),
        Constraint::Length(2),
    ])
    .split(area);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                "kda",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("   KDBX AI  {}", crate::util::VERSION),
                Style::default().fg(Color::DarkGray),
            ),
        ]))
        .block(
            Block::default()
                .borders(Borders::BOTTOM)
                .border_style(Style::default().fg(Color::DarkGray)),
        ),
        regions[0],
    );
    frame.render_widget(
        Paragraph::new(title).style(
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        regions[1],
    );
    frame.render_widget(
        Paragraph::new(description)
            .wrap(Wrap { trim: false })
            .style(Style::default().fg(Color::Gray)),
        regions[2],
    );
    if let Some(text) = input {
        let field = Paragraph::new(text)
            .block(Block::bordered().border_style(Style::default().fg(Color::Cyan)));
        frame.render_widget(field, regions[3]);
    } else {
        let rows = items.iter().map(|s| ListItem::new(*s));
        let list = List::new(rows).highlight_symbol("› ").highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
        let mut state = ListState::default().with_selected(Some(selected));
        frame.render_stateful_widget(list, regions[3], &mut state);
    }
    let hint = if input.is_some() {
        "Type a path  ·  Enter Confirm  ·  Esc Back"
    } else {
        "↑ ↓ Select  ·  Enter Confirm  ·  Esc / Q Continue later"
    };
    frame.render_widget(
        Paragraph::new(hint).style(Style::default().fg(Color::DarkGray)),
        regions[4],
    );
}

pub fn choose(title: &str, description: &str, choices: &[&str]) -> Result<Option<usize>> {
    let mut screen = Screen::open()?;
    let mut selected = 0;
    loop {
        screen
            .0
            .draw(|f| draw(f, title, description, choices, selected, None))?;
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => return Ok(None),
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Ok(None);
                }
                KeyCode::Up | KeyCode::Char('k') => selected = selected.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => {
                    selected = (selected + 1).min(choices.len() - 1)
                }
                KeyCode::Enter => return Ok(Some(selected)),
                _ => {}
            }
        }
    }
}

pub fn path(title: &str, description: &str) -> Result<Option<String>> {
    let mut screen = Screen::open()?;
    let mut text = String::new();
    loop {
        screen
            .0
            .draw(|f| draw(f, title, description, &[], 0, Some(&text)))?;
        match event::read()? {
            Event::Paste(value) => text.extend(value.chars().filter(|c| !c.is_control())),
            Event::Key(key) if key.kind == KeyEventKind::Press => match key.code {
                KeyCode::Esc => return Ok(None),
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Ok(None);
                }
                KeyCode::Enter if !text.trim().is_empty() => return Ok(Some(text)),
                KeyCode::Backspace => {
                    text.pop();
                }
                KeyCode::Char(c) if !c.is_control() => text.push(c),
                _ => {}
            },
            _ => {}
        }
        if text.len() > 16384 {
            text.truncate(16384.min(text.floor_char_boundary(16384)));
        }
    }
}

pub fn complete(title: &str, description: &str) -> Result<()> {
    choose(title, description, &["Done"])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn many_vaults_do_not_hide_actions() {
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(100, 28)).unwrap();
        terminal
            .draw(|frame| {
                draw(
                    frame,
                    "Your vaults",
                    &"Synthetic vault\n".repeat(64),
                    &["Done", "Add a vault"],
                    1,
                    None,
                )
            })
            .unwrap();
        let rendered = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(rendered.contains("Add a vault"));
        assert!(rendered.contains("Enter"));
    }
    #[test]
    fn selection_screen_renders_real_actions_and_key_hints() {
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(100, 28)).unwrap();
        terminal
            .draw(|f| {
                draw(
                    f,
                    "Choose a vault",
                    "The native process reads your master password",
                    &["Use an existing vault", "Create a new vault"],
                    1,
                    None,
                )
            })
            .unwrap();
        let rendered = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(rendered.contains("Create a new vault"));
        assert!(rendered.contains("Enter"));
        assert!(rendered.contains("kda"));
    }
}
