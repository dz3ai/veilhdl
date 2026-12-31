library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity counter is
    port (
        clk    : in  std_logic;
        rst_n  : in  std_logic;
        count  : out unsigned(7 downto 0)
    );
end entity;

architecture rtl of counter is
`protect begin
    signal count_reg : unsigned(7 downto 0);
`protect end
begin
    count <= count_reg;
`protect begin
    process(clk, rst_n)
    begin
        if rst_n = '0' then
            count_reg <= (others => '0');
        elsif rising_edge(clk) then
            count_reg <= count_reg + 1;
        end if;
    end process;
`protect end
end architecture;
