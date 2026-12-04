// Flags in the form amide-io's benchmark scripts pass them: -name value.

pub struct Args(Vec<String>);

impl Args {
    pub fn parse() -> Args {
        Args(std::env::args().skip(1).collect())
    }

    pub fn get(&self, name: &str, default: &str) -> String {
        let flag = format!("-{name}");
        self.0
            .iter()
            .position(|a| *a == flag)
            .and_then(|i| self.0.get(i + 1))
            .cloned()
            .unwrap_or_else(|| default.to_string())
    }
}
