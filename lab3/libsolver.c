#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include <unistd.h>
#include <errno.h>

#include "libgotoku.h"

#define MAIN_OFFSET 0x16c89

gotoku_t answer;
uintptr_t got_offset[200] =
    {0x1c528,
     0x1c090,
     0x1ce20,
     0x1c998,
     0x1d870,
     0x1d370,
     0x1bc38,
     0x1dbb0,
     0x1c3f0,
     0x1c108,
     0x1bc68,
     0x1dd50,
     0x1d888,
     0x1d398,
     0x1cfa8,
     0x1cad8,
     0x1c678,
     0x1c1e8,
     0x1bd50,
     0x1d740,
     0x1d250,
     0x1cdc0,
     0x1c918,
     0x1c490,
     0x1c010,
     0x1bbd0,
     0x1dcb0,
     0x1d810,
     0x1d330,
     0x1cc90,
     0x1c7f0,
     0x1c358,
     0x1bee0,
     0x1dfc0,
     0x1db08,
     0x1d630,
     0x1d1d0,
     0x1cd38,
     0x1c8c0,
     0x1bd88,
     0x1de68,
     0x1d9a0,
     0x1d4a8,
     0x1d008,
     0x1cb80,
     0x1c6c8,
     0x1c238,
     0x1be38,
     0x1df20,
     0x1d028,
     0x1cba8,
     0x1c708,
     0x1c280,
     0x1bdb0,
     0x1dea8,
     0x1d9f8,
     0x1d4e8,
     0x1d038,
     0x1cbb8,
     0x1dd90,
     0x1d8d8,
     0x1d3f8,
     0x1cef8,
     0x1ca58,
     0x1c5c0,
     0x1c138,
     0x1bcb8,
     0x1dda0,
     0x1d8c0,
     0x1c948,
     0x1c4c8,
     0x1c030,
     0x1bb48,
     0x1dc40,
     0x1d768,
     0x1d280,
     0x1cdf8,
     0x1c930,
     0x1c4b0,
     0x1d680,
     0x1d150,
     0x1ccd0,
     0x1c830,
     0x1c398,
     0x1bf18,
     0x1ba48,
     0x1db38,
     0x1d670,
     0x1d110,
     0x1dea0,
     0x1d9f0,
     0x1d4e0,
     0x1d030,
     0x1cbb0,
     0x1c6f8,
     0x1c270,
     0x1bd80,
     0x1de70,
     0x1da10,
     0x1d610,
     0x1be90,
     0x1df88,
     0x1c860,
     0x1c3c8,
     0x1d160,
     0x1cce8,
     0x1db60,
     0x1d698,
     0x1bf20,
     0x1bb28,
     0x1c8c8,
     0x1c478,
     0x1d230,
     0x1cd88,
     0x1dc68,
     0x1d790,
     0x1c058,
     0x1bb70,
     0x1c970,
     0x1d378,
     0x1ced8,
     0x1dd20,
     0x1d880,
     0x1c100,
     0x1bc18,
     0x1ca80,
     0x1c5e8,
     0x1d3e8,
     0x1cf28,
     0x1d4a0,
     0x1bd98,
     0x1de80,
     0x1c688,
     0x1c220,
     0x1cfe0,
     0x1cb48,
     0x1da20,
     0x1d510,
     0x1bdc8,
     0x1c848,
     0x1c350,
     0x1d128,
     0x1ccb8,
     0x1dac0,
     0x1d608,
     0x1be88,
     0x1df80,
     0x1c858,
     0x1c3c0,
     0x1daa8,
     0x1d620,
     0x1bee8,
     0x1dfd0,
     0x1c7f8,
     0x1c368,
     0x1d120,
     0x1ccb0,
     0x1db30,
     0x1d668,
     0x1c488,
     0x1d260,
     0x1cdc8,
     0x1dc10,
     0x1d748,
     0x1bff8,
     0x1bb20,
     0x1c928,
     0x1c4a8,
     0x1d248,
     0x1bc80,
     0x1dd58,
     0x1c588,
     0x1c118,
     0x1cec8,
     0x1ca30,
     0x1d8b8,
     0x1d3e0,
     0x1bc30,
     0x1dd88,
     0x1cb88,
     0x1d9b0,
     0x1d4b8,
     0x1bd90,
     0x1de88,
     0x1c6f0,
     0x1c278,
     0x1cff0,
     0x1cba0,
     0x1da18,
     0x1c360,
     0x1d118,
     0x1cca8,
     0x1db28,
     0x1d660,
     0x1bea8,
     0x1ba30,
     0x1c840,
     0x1c3b8,
     0x1d178,
     0x1d580};

int check(int index, gotoku_t *board)
{
    int row = index / 9;    // calculate row
    int column = index % 9; // calculate col

    for (int i = 1; i < 9; i++)
    {
        // check numbers in same col
        if (board->board[(row + i) % 9][column] == board->board[row][column])
        {
            return 0;
        }
        // check numbers in same row
        if (board->board[row][(column + i) % 9] == board->board[row][column])
        {
            return 0;
        }
    }

    int start_row = row - row % 3;          // top row in square
    int start_column = column - column % 3; // left col in square

    for (int i = 0; i < 3; i++)
    {
        for (int j = 0; j < 3; j++)
        {
            // check numbers in square
            if (board->board[start_row + i][start_column + j] == board->board[row][column] &&
                (start_row + i != row || start_column + j != column))
            {
                return 0;
            }
        }
    }

    // pass
    return 1;
}

int solve(int index, gotoku_t *board)
{
    if (index >= 81)
    {
        // all number filled, return true
        return 1;
    }
    if (board->board[index / 9][index % 9])
    {
        // number already filled, solve the next number
        return solve(index + 1, board);
    }
    else
    {
        for (int i = 1; i <= 9; i++)
        {
            // try 1 ~ 4
            board->board[index / 9][index % 9] = i;
            // check whether i is valid in sudoku
            // if check pass, solve the next number
            if (check(index, board) && solve(index + 1, board))
            {
                return 1;
            }
        }
    }
    // set value to 0 to mark it as empty
    board->board[index / 9][index % 9] = 0;
    // solve failed
    return 0;
}

void modify_got_entry(uintptr_t got_offset, uintptr_t function_ptr)
{
    uintptr_t page_start = got_offset & ~(getpagesize() - 1);

    // 讓 GOT 變成可寫
    if (mprotect((void *)page_start, getpagesize(), PROT_READ | PROT_WRITE) != 0)
    {
        perror("mprotect");
        exit(EXIT_FAILURE);
    }

    // 修改 GOT，使其指向新的函式
    void **got_entry_ptr = (void **)got_offset;
    *got_entry_ptr = (void *)function_ptr;

    // 還原 GOT 權限（只讀）
    if (mprotect((void *)page_start, getpagesize(), PROT_READ) != 0)
    {
        perror("mprotect restore");
        exit(EXIT_FAILURE);
    }
}

gotoku_t *
game_load(const char *fn)
{
    static gotoku_t *(*orig_game_load)(const char *) = NULL;
    orig_game_load = dlsym(RTLD_NEXT, "game_load");

    // 呼叫原本的 game_load
    gotoku_t *gt = orig_game_load(fn);

    // 在 fclose(fp); fprintf(stderr, GAMEPFX "game loaded\n"); 之前插入你的程式碼
    if (gt)
    {
        printf("UP113_GOT_PUZZLE_CHALLENGE\n");
        printf("SOLVER: _main = %p\n", game_get_ptr());

        answer.x = gt->x;
        answer.y = gt->y;
        for (int i = 0; i < 9; i++)
        {
            for (int j = 0; j < 9; j++)
            {
                answer.board[i][j] = gt->board[i][j];
            }
        }

        solve(0, &answer);

        uintptr_t base_addr = (uintptr_t)game_get_ptr() - MAIN_OFFSET;
        uintptr_t target_addr;
        int count = 0;
        for (int i = 0; i < 9; i++)
        {
            for (int j = 0; j < 9; j++)
            {
                target_addr = base_addr + got_offset[count++];
                switch (answer.board[i][j])
                {
                case 1:
                    modify_got_entry(target_addr, (uintptr_t)gop_fill_1);
                    break;
                case 2:
                    modify_got_entry(target_addr, (uintptr_t)gop_fill_2);
                    break;
                case 3:
                    modify_got_entry(target_addr, (uintptr_t)gop_fill_3);
                    break;
                case 4:
                    modify_got_entry(target_addr, (uintptr_t)gop_fill_4);
                    break;
                case 5:
                    modify_got_entry(target_addr, (uintptr_t)gop_fill_5);
                    break;
                case 6:
                    modify_got_entry(target_addr, (uintptr_t)gop_fill_6);
                    break;
                case 7:
                    modify_got_entry(target_addr, (uintptr_t)gop_fill_7);
                    break;
                case 8:
                    modify_got_entry(target_addr, (uintptr_t)gop_fill_8);
                    break;
                case 9:
                    modify_got_entry(target_addr, (uintptr_t)gop_fill_9);
                    break;
                default:
                    break;
                }
                target_addr = base_addr + got_offset[count++];
                modify_got_entry(target_addr, (uintptr_t)gop_right);
            }
            target_addr = base_addr + got_offset[count++];
            modify_got_entry(target_addr, (uintptr_t)gop_down);
        }
    }

    return gt;
}