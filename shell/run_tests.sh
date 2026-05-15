#!/usr/bin/env bash

test_file="$1"
test_case="$2"
main_cmd="python -W ignore -m unittest"

if [[ -z $test_file ]]; then

	for file in tests/*.py; do
		printf "Running tests in %s\n" "$file";
		eval "$main_cmd $file";
		printf "\n\n";
	done
else
	if [[ -z $test_case ]]; then
		echo "Running tests in $test_file";
		eval "$main_cmd $test_file";
	else
		echo "Running $test_case in $test_file"
		eval "$main_cmd $test_case";
	fi
fi

