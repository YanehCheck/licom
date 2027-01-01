#pragma once

#include <cstdio>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

#include "cli/console.hpp"
#include "win_node_runner.hpp"

namespace licom_win_ref_client::cli {

	struct Command {
		std::string name;
		std::string usage;
		std::string help;
		std::function<bool(std::istringstream&, licom::ports::win::WinNodeRunner&)> fn;
	};

	class CommandRegistry {
	public:
		void add(std::string name, std::string usage, std::string help,
		         std::function<bool(std::istringstream&, licom::ports::win::WinNodeRunner&)> fn) {
			commands_.push_back(
				Command{ std::move(name), std::move(usage), std::move(help), std::move(fn) });
		}

		bool dispatch(const std::string& line, licom::ports::win::WinNodeRunner& runner) const {
			std::istringstream iss(line);
			std::string cmd_name;
			if (!(iss >> cmd_name))
				return true;
			for (const auto& c : commands_) {
				if (c.name == cmd_name)
					return c.fn(iss, runner);
			}
			print_sync("Unknown command (type 'help')");
			return true;
		}

		void print_help() const {
			std::ostringstream out;
			out << "Commands:\n";
			for (const auto& c : commands_) {
				char line[160];
				std::snprintf(line, sizeof(line), "  %-10s %-20s %s\n", c.name.c_str(),
				              c.usage.c_str(), c.help.c_str());
				out << line;
			}
			print_sync(out.str());
		}

	private:
		std::vector<Command> commands_;
	};

} // namespace licom_win_ref_client::cli
